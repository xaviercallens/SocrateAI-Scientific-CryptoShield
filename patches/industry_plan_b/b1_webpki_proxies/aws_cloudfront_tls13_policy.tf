# Plan B [P0.1 / Wave B1] — Terraform AWS CloudFront Hardened TLS 1.3_2025 + Validated ACM P-384 (us-east-1)
# Complies with NSA PP-26-4956 Action 2 (TLS 1.3-only) & Google Chrome 164 (Mar 15, 2027 P-256 CA cutoff).
# Note: AWS CloudFront requires ACM certificates to be provisioned in `us-east-1` (`provider = aws.us_east_1`).
# STRICT profile: `TLSv1.3_2025` is TLS 1.3 only for viewers. Certificate: EC_secp384r1 meets Chrome 164 / CNSA 1.0
# but does not mitigate a structural ECDLP advance; an imported RSA-3072/4096 certificate is the non-ECC hedge.

resource "aws_acm_certificate" "cloudfront_p384" {
  provider          = aws.us_east_1
  domain_name       = "cdn.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "cloudfront_p384" {
  provider                = aws.us_east_1
  certificate_arn         = aws_acm_certificate.cloudfront_p384.arn
  validation_record_fqdns = [for record in aws_route53_record.cloudfront_p384_validation : record.fqdn]
}

resource "aws_cloudfront_response_headers_policy" "planb_hsts" {
  name = "planb-strict-hsts-policy"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 63072000
      include_subdomains         = true
      preload                    = true
      override                   = true
    }
  }
}

resource "aws_cloudfront_distribution" "planb_tls13_cdn" {
  enabled         = true
  is_ipv6_enabled = true
  aliases         = ["cdn.example.com"]

  origin {
    domain_name = "origin.example.com"
    origin_id   = "planb-tls13-origin"

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      # AWS CloudFront OriginSslProtocols API enum accepts at most "TLSv1.2"; CloudFront automatically
      # negotiates TLS 1.3 when the origin enforces TLS 1.3 minimum (e.g. openssl35_rfc10024_hybrid.cnf / ALB TLS 1.3).
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }

  default_cache_behavior {
    target_origin_id           = "planb-tls13-origin"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    response_headers_policy_id = aws_cloudfront_response_headers_policy.planb_hsts.id
    cache_policy_id            = "658327ea-f89d-4fab-a63d-7e88639e58f6"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.cloudfront_p384.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.3_2025"
  }
}
