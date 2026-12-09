# Plan B [P0.1] — Terraform AWS ALB Hardened TLS 1.3 + Validated ACM P-384 Certificate
# Complies with NSA PP-26-4956 Action 2 (TLS 1.3-only) & Chrome 164 (Mar 15, 2027 P-256 CA cutoff).
# Classical TLS 1.3 interim policy: `ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04`.
# Post-Quantum hybrid TLS 1.3 policy (recommended in supported AWS regions): `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`.
# STRICT profile: TLS13-1-3 policies are TLS 1.3 only. If client telemetry still shows TLS 1.2, the AWS policy
# family that also allows TLS 1.2 with PQ key exchange is `ELBSecurityPolicy-TLS13-1-2-PQ-*` (check the current AWS
# policy table for the exact name before use).
# Certificate: EC_secp384r1 meets Chrome 164 / CNSA 1.0 but does not mitigate a structural ECDLP advance; for the
# non-ECC hedge import an RSA-3072/4096 certificate (check which key algorithms ACM can issue vs. import).

resource "aws_acm_certificate" "planb_p384" {
  domain_name       = "app.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "planb_p384" {
  certificate_arn         = aws_acm_certificate.planb_p384.arn
  validation_record_fqdns = [for record in aws_route53_record.planb_p384_validation : record.fqdn]
}

resource "aws_lb_listener" "https_tls13_only" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
  certificate_arn   = aws_acm_certificate_validation.planb_p384.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
