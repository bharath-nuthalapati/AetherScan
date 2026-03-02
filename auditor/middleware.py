from django.utils.deprecation import MiddlewareMixin
from django.conf import settings

class SecurityHeadersMiddleware(MiddlewareMixin):
    def process_response(self, request, response):
        """
        Injects security headers, including a strict Content-Security-Policy
        """
        # Strict CSP - Only allow local assets, specific CDNs for fonts/icons, no inline scripts
        nonce = getattr(request, 'csp_nonce', '')
        
        csp_rules = [
            "default-src 'self'",
            "img-src 'self' data:",
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net",
            "font-src 'self' data: https://fonts.gstatic.com https://cdn.jsdelivr.net",
            f"script-src 'self' 'nonce-{nonce}'" if nonce else "script-src 'self'",
            "connect-src 'self'",
            "frame-src 'none'",
            "object-src 'none'"
        ]
        
        # We allow unsafe-inline for styles currently because Django's admin or plugins
        # sometimes inject them, but scripts are strictly self.
        response['Content-Security-Policy'] = "; ".join(csp_rules)
        
        # Enforce HTTPS if not DEBUG
        if not settings.DEBUG:
            response['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
            
        # Standard safety headers
        if 'X-Content-Type-Options' not in response:
            response['X-Content-Type-Options'] = 'nosniff'
        if 'Referrer-Policy' not in response:
            response['Referrer-Policy'] = 'same-origin'
            
        return response
