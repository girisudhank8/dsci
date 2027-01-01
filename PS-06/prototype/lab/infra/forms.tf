# forms stands behind an AWS load balancer. Everything agrees here, and everything is still classical.
locals {
  app_port = 15016
}

resource "aws_lb_target_group" "forms" {
  name     = "forms"
  port     = local.app_port
  protocol = "HTTP"
}

resource "aws_acm_certificate" "forms" {
  domain_name       = "forms.lab"
  validation_method = "DNS"
}

resource "aws_lb_listener" "forms" {
  port            = 443
  protocol        = "HTTPS"
  ssl_policy      = "ELBSecurityPolicy-TLS13-1-3-2021-06"
  certificate_arn = aws_acm_certificate.forms.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.forms.arn
  }
}

# resource "tls_private_key" "old" { algorithm = "RSA" }
resource "aws_kms_key" "forms" {
  description              = "signs the receipts"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}
