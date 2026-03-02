from django import template
from django.template.defaultfilters import stringfilter
from django.utils.safestring import mark_safe
import re
import logging

register = template.Library()
logger = logging.getLogger(__name__)
RE_TEMPLATE_PLACEHOLDER = re.compile(r"\{\{\s*[^{}]+\s*\}\}")

@register.filter(name='strip_placeholders')
@stringfilter
def strip_placeholders(value):
    cleaned = RE_TEMPLATE_PLACEHOLDER.sub("", value)
    cleaned = cleaned.replace("{{", "").replace("}}", "")
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()

@register.filter
@stringfilter
def markdown(value):
    try:
        import markdown as md
        import bleach
        
        # 1. Convert Markdown to raw HTML
        raw_html = md.markdown(value, extensions=['fenced_code', 'codehilite'])
        
        # 2. Define safe tags and attributes
        allowed_tags = bleach.ALLOWED_TAGS + [
            'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
            'pre', 'code', 'span', 'div', 'br', 'hr',
            'ul', 'ol', 'li', 'strong', 'em', 'table',
            'thead', 'tbody', 'tr', 'th', 'td', 'blockquote'
        ]
        allowed_attrs = {
            '*': ['class', 'id'],
            'a': ['href', 'title', 'target'],
            'img': ['src', 'alt', 'title']
        }
        
        # 3. Sanitize HTML
        safe_html = bleach.clean(
            raw_html,
            tags=allowed_tags,
            attributes=allowed_attrs,
            strip=True
        )
        
        return mark_safe(safe_html)
    except ImportError as e:
        logger.warning(f"Required library missing for markdown text: {e}")
        return value
    except Exception as e:
        logger.error(f"Error rendering markdown: {e}")
        return value
