# Risk model: the rule, the evidence and the limits

This is the reference for `rank.py`. PS-06 says the risk model must be your own work, and you will be asked to defend it. Every number below has a source or is marked as judgement.

## The rule

Each finding gets a tier from two questions.

**1. Is it late?** This is Mosca's rule: *years it must hold + years the change takes > years left until a quantum computer*. Nobody knows the last number, so the tool asks twice: once for an early year (2030) and once for a late year (2035).

**2. Does it matter?** Yes for high criticality. Yes for medium criticality if partners or the internet can reach it. Otherwise no.

| | It matters | It matters less |
|---|---|---|
| **Late even if quantum computers come in 2035** | Tier 1, start now | Tier 2 |
| **Late only if they come in 2030** | Tier 2, plan next | Tier 3 |
| **In time either way** | Tier 3, next normal update | Tier 3 |

**Worked example.** Health records must stay secret for 30 years. Data sent in 2027 must hold until 2057, which is past 2035. The service is critical, so it is tier 1. The same service's website certificate expires in one year and needs one year to change, so it can wait until 2028 even if quantum computers come in 2030. It is tier 3.

Special cases:

- **Already broken** (MD5, 3DES): always late.
- **Draft post-quantum algorithms** (Kyber): tier 2 if it matters, otherwise tier 3.
- **Certificate keys** must hold until the longest certificate expires. The same key type used in code to sign documents must hold as long as the documents.
- **India's dates** can also make an item late or due soon. They matter most for critical infrastructure.
- **The six-factor score** only sorts items inside a tier.

## Where each number comes from

| Choice | Value | Evidence | Strength |
|---|---|---|---|
| The formula | Mosca's rule | India's task force tells organisations to use it [1, p. 110]. NIST describes it too [2, p. 8] | Strong |
| Early year | 2030 | India's report puts the likely window at 2030 to 2032 [1, p. 104]. NIST deprecates RSA and elliptic curves after 2030 [2, p. 13] | Good |
| Late year | 2035 | Surveyed experts give a 28 to 49% chance within 10 years and 51 to 70% within 15 [4], so it could also be later. NIST disallows these algorithms after 2035 in any case [2, p. 13] | Cautious, uncertain |
| India's dates | Urgent work by end of 2030, all by 2033. Critical infrastructure: 2028 and 2029 | [1, p. 104 and 115] | Strong |
| Long secrets go first | 10 years or more always counts as late | The EU calls this high risk if a leak would still do significant harm [3, p. 10] | Strong |
| Encryption before website certificates | Different queues and dates | Recorded traffic can be decrypted later. A login or handshake is safe until a quantum computer exists [2, p. 9] | Strong |
| Exposure counts | Internal-only medium services stay out of tier 1 | PS-06 asks for exposure. The EU rule does not use it | Our judgement |
| Cut-off for "matters" | 0.59 | The middle of the widest gap between the service types it separates (0.54 and 0.64) | Our judgement |
| Time a change takes | Configuration 0.5 years, certificate 1, code 2 | We found no published figure per change, only for whole organisations | **Guess** |

## Is it fair?

"Fair" here means that like cases are treated alike, and a worse case never ranks lower. The tests check this over every combination of 9 time spans, 3 criticality levels and 3 exposure levels:

- A worse fact never makes an item less urgent.
- Not answering a question never looks better than answering it. The report shows the worst tier, the best tier and what to find out.
- Not knowing where a setting lives never looks better than knowing.
- The same facts give the same tier, whatever the service name, the algorithm, the order or the number of repeats.
- Critical infrastructure is never ranked as less urgent than an ordinary service with the same facts.

## How much depends on our choices?

3,000 made-up services, each choice changed on its own. Weights and years can be set in `estate.toml`. The cut-off and work times are at the top of `rank.py`.

| Change | Tier 1 / 2 / 3 | Keep their tier |
|---|---|---|
| As proposed | 23% / 42% / 35% | |
| Weights moved by up to 20% | | 99% on average, 91% at worst |
| Work times halved | 23% / 38% / 39% | 96% |
| Work times doubled | 30% / 46% / 25% | 82% |
| Cut-off anywhere from 0.55 to 0.63 | 23% / 42% / 35% | 100% |
| Cut-off 0.75 | 13% / 42% / 45% | 81% |
| Years 2028 to 2035 | 23% / 49% / 28% | 93% |
| Years 2030 to 2032 | 36% / 40% / 24% | 75% |
| Years 2030 to 2040 | 10% / 46% / 44% | 78% |

No change moved any service by two tiers. The late year matters most.

## What changed, and why

| Version | Lab tiers 1 / 2 / 3 | Made-up services |
|---|---|---|
| Cut-offs on one score | 22 / 6 / 1 | 52% / 46% / 2% |
| First date-based rule | 6 / 9 / 14 | 13% / 33% / 54% |
| **This version** | **12 / 4 / 13** | **23% / 42% / 35%** |

The lab had 11 services when these were compared. It now has 14, and this version gives 14 / 4 / 17.

The first date-based rule put fewer items in tier 1, but checking it against the sources showed that it was too lenient:

- It used 2035 as the only quantum year. That is when NIST stops allowing RSA, not when it may be broken.
- It kept critical internal systems, and an archive holding 25-year secrets, out of tier 1.
- It read "by 2033" as the start of 2033, not the end.
- It counted only the last certificate when a service had several with the same key type.

## Limits

- No answer key for "correct" priority exists. These checks show that the rule is consistent and agrees with published guidance, not that every tier is right.
- It has not been tried with a real organisation.
- The lab services were chosen to have problems, so their share in tier 1 says nothing about a normal organisation.
- The answers depend on what the owner types in. A wrong shelf life gives a wrong tier.
- One change can appear as several items, such as X25519 and P-256 on the same nginx line. The summary also counts services for this reason.

## Before you submit

1. **Rebuild this in your own words and code.** PS-06 lists the risk model as your own work, and Rule 17 requires you to disclose AI use.
2. **Settle the "guess" row.** Time one configuration change and one code change in your lab, or ask someone who runs servers.
3. **Practise these questions.** Why two years and not one? Why are certificates in tier 3? Why does an internal system with medium importance stay out of tier 1? What happens if an owner does not answer?

## Sources

1. Department of Science and Technology, [Quantum-Safe Ecosystem in India](https://www.dst.gov.in/static/uploads/2026/07/dba5f97fa8f4c8db5ef668306548a470.pdf), May 2026.
2. NIST, [IR 8547, Transition to Post-Quantum Cryptography Standards](https://doi.org/10.6028/NIST.IR.8547), final, October 2026.
3. EU NIS Cooperation Group, [Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography), June 2025. Read from [this copy](https://www.key4biz.it/wp-content/uploads/2025/06/Roadmap_on_postquantum_cryptography_PzBJxNUYyeuEdVUacWL696DofZQ_117507.pdf).
4. Global Risk Institute, [Quantum Threat Timeline Report 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/), published March 2026. Only the web page was read, not the full report.
