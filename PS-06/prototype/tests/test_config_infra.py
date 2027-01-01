import base64
from textwrap import dedent

from cbomviews.config_infra import scan_infrastructure


def scan(at=None, **files):
    return scan_infrastructure({n.replace("_dot_", "."): dedent(t).lstrip("\n") for n, t in files.items()}, at or {})


def groups(server):
    return server.groups and [g.identity.name.removesuffix(" key-exchange") for g in server.groups]


CLUSTER = """
    apiVersion: v1
    kind: ConfigMap
    metadata: {name: ingress-nginx-controller, namespace: ingress-nginx}
    data:
      ssl-protocols: "TLSv1.3"
      ssl-ecdh-curve: "X25519MLKEM768:X25519"
    ---
    apiVersion: networking.k8s.io/v1
    kind: Ingress
    metadata: {name: permits}
    spec:
      tls:
        - hosts: [permits.lab]
          secretName: permits-tls
      rules:
        - host: permits.lab
          http:
            paths:
              - path: /
                backend: {service: {name: permits, port: {name: web}}}
    ---
    apiVersion: v1
    kind: Service
    metadata: {name: permits}
    spec:
      selector: {app: permits}
      ports: [{name: web, port: 80, targetPort: http}]
    ---
    apiVersion: apps/v1
    kind: Deployment
    metadata: {name: permits}
    spec:
      template:
        metadata: {labels: {app: permits}}
        spec:
          containers:
            - name: app
              ports: [{name: http, containerPort: 15015}]
"""


def test_kubernetes_ingress_is_followed_to_the_container_port():
    r = scan({"Ingress/permits": "127.0.0.1:18454"}, k8s_dot_yaml=CLUSTER)
    (s,) = r.servers
    assert (s.where, s.names, s.listens) == ("k8s.yaml:9", ["permits.lab"], [("127.0.0.1", 18454, True)])
    assert groups(s) == ["X25519MLKEM768", "ECDH-X25519"] and s.groups[0].where == "k8s.yaml:6"
    assert s.targets == [("permits", 15015)] and s.protocols == ["TLSv1.3"] and s.protocols_at == "k8s.yaml:5"
    assert s.words.setting == "ssl-ecdh-curve" and r.gaps == []


def test_kubernetes_without_an_address_or_a_group_list_is_a_gap():
    r = scan(k8s_dot_yaml=CLUSTER.replace('      ssl-ecdh-curve: "X25519MLKEM768:X25519"\n', ""))
    assert r.servers[0].listens == [] and groups(r.servers[0]) is None
    assert any('"Ingress/permits"' in g for g in r.gaps) and any("ssl-ecdh-curve is not set" in g for g in r.gaps)


def test_a_number_as_target_port_and_a_service_without_one():
    for written in ("port: 80, targetPort: 15015", "port: 15015"):
        r = scan(k8s_dot_yaml=CLUSTER.replace("port: 80, targetPort: http", written))
        assert r.servers[0].targets == [("permits", 15015)]


def test_nginx_conf_inside_a_configmap_is_read_with_its_real_lines():
    r = scan(site_dot_yaml="""
        apiVersion: v1
        kind: ConfigMap
        metadata: {name: proxy}
        data:
          default.conf: |
            server {
              listen 127.0.0.1:18460 ssl;
              ssl_ecdh_curve X25519MLKEM768;
              location / { proxy_pass http://127.0.0.1:15001; }
            }
    """)
    (s,) = r.servers
    assert s.listens == [("127.0.0.1", 18460, True)] and s.groups[0].where == "site.yaml:8"
    assert s.targets == [("127.0.0.1", 15001)]


def test_tls_secret_shows_the_certificate_and_never_the_key(certificate):
    cert, key = (base64.b64encode(p.read_bytes()).decode() for p in certificate)
    secret = f"apiVersion: v1\nkind: Secret\nmetadata: {{name: permits-tls}}\ntype: kubernetes.io/tls\ndata:\n  tls.crt: {cert}\n  tls.key: {key}\n"
    r = scan_infrastructure({"k8s.yaml": dedent(CLUSTER), "secret.yaml": secret}, {})
    (c,) = r.servers[0].certificates
    assert c.key_identity.name == "RSA-2048 key" and c.file == "secret.yaml:6"
    assert any("private key" in g and "secret.yaml:7" in g for g in r.gaps)
    assert key[:40] not in repr(r)


def test_certificate_requests_name_the_key():
    r = scan(k8s_dot_yaml=CLUSTER, cert_dot_yaml="""
        apiVersion: cert-manager.io/v1
        kind: Certificate
        metadata: {name: permits}
        spec:
          secretName: permits-tls
          privateKey: {algorithm: ECDSA, size: 384}
        ---
        apiVersion: cert-manager.io/v1
        kind: Certificate
        metadata: {name: other}
        spec: {secretName: other}
    """)
    assert [(f.identity.name, f.where, f.symbol) for f in r.findings] == [
        ("EC-P-384 key", "cert.yaml:6", "Certificate/permits"), ("RSA-2048 key", "cert.yaml:9", "Certificate/other")]


def test_traefik_and_envoy_lists():
    r = scan({"TLSOption/default": "127.0.0.1:1", "ClientTrafficPolicy/edge": "127.0.0.1:2"}, t_dot_yaml="""
        apiVersion: traefik.io/v1alpha1
        kind: TLSOption
        metadata: {name: default}
        spec:
          minVersion: VersionTLS13
          curvePreferences: [X25519MLKEM768, CurveP256]
        ---
        apiVersion: gateway.envoyproxy.io/v1alpha1
        kind: ClientTrafficPolicy
        metadata: {name: edge}
        spec:
          tls:
            ecdhCurves:
              - X25519
    """)
    assert [(groups(s), s.groups[0].line) for s in r.servers] == [(["X25519MLKEM768", "ECDH-P-256"], 6), (["ECDH-X25519"], 14)]
    assert r.servers[0].protocols == ["TLSv1.3"]


def test_helm_templates_and_other_yaml():
    r = scan(chart_dot_yaml="kind: Ingress\nspec: {{ .Values.x }}\n  {{- end }}\n", ci_dot_yml="on: push\njobs: {a: [1, 2]}\n", odd_dot_yaml="[1, 2]\n")
    assert r.servers == [] and len(r.gaps) == 1 and "helm template" in r.gaps[0]


LISTENER = """
    variable "policy" { default = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" }
    locals { app_port = 15016 }

    resource "aws_lb_target_group" "forms" {
      port     = local.app_port
      protocol = "HTTP"
    }
    resource "aws_lb_listener" "forms" {
      port            = 443
      protocol        = "HTTPS"   # the public door
      ssl_policy      = var.policy
      certificate_arn = aws_acm_certificate.forms.arn
      default_action {
        type             = "forward"
        target_group_arn = aws_lb_target_group.forms.arn
      }
    }
    resource "aws_acm_certificate" "forms" {
      domain_name   = "forms.lab"
      key_algorithm = "EC_prime256v1"
    }
"""


def test_aws_listener_policy_stands_for_a_group_list():
    r = scan({"aws_lb_listener.forms": "127.0.0.1:18455"}, main_dot_tf=LISTENER)
    (s,) = r.servers
    assert s.where == "main.tf:8" and s.listens == [("127.0.0.1", 18455, True)] and s.targets == [("aws_lb_target_group.forms", 15016)]
    assert groups(s) == ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ECDH-X25519", "ECDH-P-256", "ECDH-P-384", "ECDH-P-521"]
    assert s.groups[0].where == "main.tf:11" and s.protocols == ["TLSv1.2", "TLSv1.3"]
    assert [(f.identity.name, f.where) for f in r.findings] == [("EC-P-256 key", "main.tf:20")]


def test_a_missing_policy_means_the_old_default_and_names_the_new_one():
    r = scan(main_dot_tf=LISTENER.replace("      ssl_policy      = var.policy\n", ""))
    s = r.servers[0]
    assert groups(s) == ["ECDH-P-256", "ECDH-P-384", "ECDH-P-521"] and "TLSv1.3" not in s.protocols
    assert s.policy == "ELBSecurityPolicy-2016-08" and s.better_policy == "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"
    assert any("ELBSecurityPolicy-2016-08" in g and "default" in g for g in r.gaps)


def test_an_unknown_policy_or_value_is_a_gap_not_a_guess():
    for written in ('"ELBSecurityPolicy-TLS14-2030"', "var.unset", "data.aws_x.y.z"):
        r = scan(main_dot_tf=LISTENER.replace("var.policy", written))
        assert groups(r.servers[0]) is None and any("main.tf:11" in g for g in r.gaps)


def test_every_policy_has_a_post_quantum_neighbour_with_the_same_protocols():
    from cbomviews.config_infra import AWS, better_policy
    for name, (names, protocols) in AWS.items():
        new = better_policy(name)
        assert "MLKEM" in "".join(AWS[new][0]) and set(protocols) <= set(AWS[new][1]), name
        assert ("FIPS" in new) == ("FIPS" in name), name


def test_plain_http_listeners_are_not_tls():
    assert scan(main_dot_tf=LISTENER.replace('"HTTPS"', '"HTTP"')).servers == []


def test_keys_made_by_terraform():
    r = scan(keys_dot_tf="""
        resource "tls_private_key" "a" {
          algorithm = "RSA"
        }
        resource "tls_private_key" "b" {
          algorithm   = "ECDSA"
          ecdsa_curve = "P384"
        }
        resource "aws_kms_key" "sign" {
          customer_master_key_spec = "ECC_NIST_P256"
          key_usage                = "SIGN_VERIFY"
        }
        resource "aws_kms_key" "pq" { customer_master_key_spec = "ML_DSA_65" }
        resource "aws_kms_key" "data" { description = "RSA_2048 is gone" }
        resource "azurerm_key_vault_key" "k" {
          key_type = "RSA"
          key_size = 3072
        }
        resource "google_kms_crypto_key" "g" {
          version_template { algorithm = "RSA_SIGN_PKCS1_4096_SHA512" }
        }
    """)
    assert [(f.identity.name, f.line) for f in r.findings] == [
        ("RSA-2048 key", 2), ("EC-P-384 key", 5), ("EC-P-256 key", 9), ("ML-DSA-65 signature", 12), ("AES-256 key", 13), ("RSA-3072 key", 15),
        ("RSA-4096 key", 19)]


def test_terraform_syntax_that_must_not_confuse_it():
    r = scan(main_dot_tf="""
        /* resource "tls_private_key" "no" { algorithm = "RSA" } */
        locals {
          text = <<-EOT
            resource "tls_private_key" "no" { algorithm = "RSA" }
          EOT
          map  = { a = 1, "b" : [1, 2, { c = "}" }] }
          deep = "x${lookup(local.map, "a", "}")}y"
          n    = var.big ? 1 : 2
        }
        // comment {
        resource "tls_private_key" "yes" { algorithm = "ED25519" }
    """)
    assert [(f.identity.name, f.line) for f in r.findings] == [("EdDSA-Ed25519 key", 11)] and r.gaps == []


def test_broken_terraform_is_a_gap():
    for text in ('resource "a" "b" {', "}", 'x = "open', "resource {{{{", "a = [" * 3000):
        assert len(scan_infrastructure({"x.tf": text}, {}).gaps) == 1, text[:20]


def test_traefik_and_envoy_are_followed_to_the_container():
    r = scan({"TLSOption/strict": "127.0.0.1:1", "ClientTrafficPolicy/edge": "127.0.0.1:2"}, t_dot_yaml="""
        apiVersion: v1
        kind: List
        items:
          - {apiVersion: traefik.io/v1alpha1, kind: TLSOption, metadata: {name: strict}, spec: {minVersion: VersionTLS12}}
          - apiVersion: traefik.io/v1alpha1
            kind: IngressRoute
            metadata: {name: a}
            spec:
              routes: [{match: "Host(`a.lab`) && PathPrefix(`/`)", services: [{name: a, port: 80}]}]
              tls: {options: {name: strict}}
          - {apiVersion: v1, kind: Service, metadata: {name: a}, spec: {ports: [{port: 80, targetPort: 9001}]}}
          - {apiVersion: v1, kind: Service, metadata: {name: b}, spec: {ports: [{port: 80, targetPort: 9002}]}}
          - apiVersion: gateway.envoyproxy.io/v1alpha1
            kind: ClientTrafficPolicy
            metadata: {name: edge}
            spec: {targetRefs: [{kind: Gateway, name: gw}], tls: {minVersion: "1.3"}}
          - apiVersion: gateway.networking.k8s.io/v1
            kind: HTTPRoute
            metadata: {name: b}
            spec: {parentRefs: [{name: gw}], hostnames: [b.lab], rules: [{backendRefs: [{name: b, port: 80}]}]}
    """)
    assert [(s.names, s.targets, s.protocols) for s in r.servers] == [
        (["a.lab"], [("a", 9001)], ["TLSv1.2", "TLSv1.3"]), (["b.lab"], [("b", 9002)], ["TLSv1.3"])]
    assert any("curvePreferences is not set" in g and "Go" in g for g in r.gaps) and any("ecdhCurves is not set" in g and "classical" in g for g in r.gaps)


def test_listener_rules_and_weighted_groups_are_followed():
    r = scan({"aws_lb_listener.forms": "127.0.0.1:1"}, a_dot_tf=LISTENER, b_dot_tf="""
        resource "aws_lb_listener_rule" "more" {
          listener_arn = aws_lb_listener.forms.arn
          action {
            type = "forward"
            forward {
              target_group { arn = aws_lb_target_group.other[0].arn }
            }
          }
        }
        resource "aws_lb_target_group" "other" { port = 9100 }
    """)
    assert r.servers[0].targets == [("aws_lb_target_group.forms", 15016), ("aws_lb_target_group.other", 9100)]


def test_values_from_tfvars_win_over_defaults():
    r = scan(main_dot_tf=LISTENER, terraform_dot_tfvars='policy = "ELBSecurityPolicy-TLS13-1-3-2021-06"\n')
    assert r.servers[0].policy == "ELBSecurityPolicy-TLS13-1-3-2021-06"


def test_folders_do_not_share_values():
    r = scan_infrastructure({"a/x.tf": 'locals { k = "RSA" }\n', "b/x.tf": 'resource "tls_private_key" "b" { algorithm = local.k }\n'}, {})
    assert r.findings == [] and "decided at run time" in r.gaps[0]


def test_an_address_that_names_nothing_is_reported():
    assert scan({"Ingress/typo": "127.0.0.1:1"}, x_dot_tf="").gaps == ['[addresses]: no file describes "Ingress/typo"']


def test_an_ingress_of_another_controller_gets_no_nginx_settings():
    r = scan(k8s_dot_yaml=CLUSTER.replace("      tls:\n        - hosts", "      ingressClassName: kong\n      tls:\n        - hosts"))
    assert groups(r.servers[0]) is None and any("its controller is kong" in g for g in r.gaps)


def test_a_workload_in_another_namespace_is_not_the_one_behind_the_service():
    other = CLUSTER.replace("kind: Deployment\n    metadata: {name: permits}", "kind: Deployment\n    metadata: {name: permits, namespace: test}")
    r = scan(k8s_dot_yaml=other)
    assert r.servers[0].targets == [] and any("could not be followed to a container" in g for g in r.gaps)


def test_two_controllers_or_an_automatic_list_give_no_groups():
    second = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: ingress-nginx-controller, namespace: two}\ndata: {ssl-ecdh-curve: X25519}\n"
    r = scan(k8s_dot_yaml=CLUSTER, more_dot_yaml=second)
    assert groups(r.servers[0]) is None and any("more than one ConfigMap fits" in g for g in r.gaps)
    r = scan(k8s_dot_yaml=CLUSTER.replace("X25519MLKEM768:X25519", "auto"))
    assert groups(r.servers[0]) is None and any("ssl-ecdh-curve is not set" in g for g in r.gaps)


def test_defaults_of_cert_manager_and_the_certificate_an_ingress_uses():
    r = scan(k8s_dot_yaml=CLUSTER, cert_dot_yaml="""
        kind: Certificate
        metadata: {name: permits-tls}
        spec: {secretName: other, privateKey: {algorithm: ECDSA}}
        ---
        kind: Certificate
        metadata: {name: named-differently}
        spec: {secretName: permits-tls, privateKey: {algorithm: MLDSA}}
    """)
    assert [(f.identity.name, f.symbol) for f in r.findings] == [("ML-DSA-44 signature", "Certificate/named-differently"), ("EC-P-384 key", "Certificate/permits-tls")]
    assert [f.symbol for f in r.servers[0].also] == ["Certificate/named-differently"]


def test_what_belongs_to_another_listener_or_is_imported_is_left_alone():
    r = scan(a_dot_tf=LISTENER, b_dot_tf="""
        resource "aws_lb_listener_rule" "elsewhere" {
          listener_arn = aws_lb_listener.another.arn
          action { target_group_arn = aws_lb_target_group.wrong.arn }
        }
        resource "aws_lb_target_group" "wrong" { port = 9100 }
        resource "aws_acm_certificate" "imported" { private_key = file("x.key") }
        resource "tls_private_key" "t" { algorithm = "${var.kind}-x" }
    """)
    assert r.servers[0].targets == [("aws_lb_target_group.forms", 15016)]
    assert [f.symbol for f in r.findings] == ["aws_acm_certificate.forms"] and any("tls_private_key.t is decided at run time" in g for g in r.gaps)
