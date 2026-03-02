from django.db import models
from django.contrib.auth.models import User

class AuditHistory(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    filename = models.CharField(max_length=255, db_index=True)
    language = models.CharField(max_length=50)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    vuln_count = models.IntegerField(default=0)
    severity = models.CharField(max_length=20, default='Low')
    report_data = models.JSONField(null=True, blank=True)

    def __str__(self):
        return f"{self.user.username} - {self.filename}"
