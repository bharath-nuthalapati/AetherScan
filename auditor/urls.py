from django.urls import path
from django.contrib.auth import views as auth_views
from . import views

app_name = 'auditor'

urlpatterns = [
    path('', views.index, name='index'),
    path('signup/', views.signup, name='signup'),
    path('login/', auth_views.LoginView.as_view(template_name='auditor/login.html'), name='login'),
    path('logout/', auth_views.LogoutView.as_view(), name='logout'),
    path('history/', views.history, name='history'),
    path('report/<int:audit_id>/', views.report_detail, name='report_detail'),
    path('dataset-test/', views.dataset_test, name='dataset_test'),
]
