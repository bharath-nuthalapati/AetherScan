from django.shortcuts import render, redirect, get_object_or_404
from django.core.files.storage import FileSystemStorage
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from .forms import SignUpForm
from .models import AuditHistory
from django.conf import settings
import csv
import json
import pandas as pd
import os
import re
from django.core.paginator import Paginator

# Precompiled Regex for Performance
RE_PYTHON = re.compile(r'(import\s+\w+|def\s+\w+\(|class\s+\w+:|print\()')
RE_JAVASCRIPT = re.compile(r'(function\s+\w+|const\s+\w+\s*=|let\s+\w+\s*=|var\s+\w+\s*=|console\.log)')
RE_C_CPP = re.compile(r'(#include\s+<|int\s+main\s*\(|std::)')
RE_JAVA = re.compile(r'(public\s+class|public\s+static\s+void\s+main|System\.out\.println)')
RE_HTML = re.compile(r'(<!DOCTYPE html>|<html|<body|<div)', re.IGNORECASE)
RE_SQL = re.compile(r'(SELECT\s+\*|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)', re.IGNORECASE)
RE_TEMPLATE_PLACEHOLDER = re.compile(r"\{\{\s*[^{}]+\s*\}\}")
RE_CODE_BLOCK = re.compile(r"```(?:[a-zA-Z0-9_+-]+)?\s*([\s\S]*?)```", re.MULTILINE)

def _clean_report_text(value):
    if not isinstance(value, str):
        return value
    cleaned = RE_TEMPLATE_PLACEHOLDER.sub("", value)
    cleaned = cleaned.replace("{{", "").replace("}}", "")
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()

def _first_meaningful_line(text):
    if not isinstance(text, str):
        return ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#') or line.startswith('//'):
            continue
        return line
    return ""

def _extract_fix_line(finding):
    ai_text = finding.get('ai_remediation', '')
    remediation_text = finding.get('remediation', '')
    source_text = ai_text if isinstance(ai_text, str) and ai_text.strip() else remediation_text

    if not isinstance(source_text, str) or not source_text.strip():
        return ""

    block = RE_CODE_BLOCK.search(source_text)
    if block:
        code = _clean_report_text(block.group(1))
        return _first_meaningful_line(code)

    return _first_meaningful_line(_clean_report_text(source_text))

def sanitize_report_result(result):
    if not isinstance(result, dict):
        return result

    result['executive_summary'] = _clean_report_text(result.get('executive_summary', ''))

    for idx, finding in enumerate(result.get('findings', []), start=1):
        if not isinstance(finding, dict):
            continue
        finding['index'] = idx
        for field in ['type', 'category', 'message', 'description', 'remediation', 'ai_remediation']:
            if field in finding:
                finding[field] = _clean_report_text(finding.get(field))

        code_snippet = _clean_report_text(finding.get('code_snippet', ''))
        finding['code_snippet'] = code_snippet
        finding['vulnerable_line_text'] = _first_meaningful_line(code_snippet)
        finding['fix_line_text'] = _extract_fix_line(finding)
    return result

def _build_fix_plan(result):
    fix_plan = []
    seen_types = set()
    for f in result.get('findings', []):
        vuln_type = f.get('type')
        if vuln_type and vuln_type not in seen_types:
            seen_types.add(vuln_type)
            count = sum(1 for x in result.get('findings', []) if x.get('type') == vuln_type)
            effort = "High" if f.get('severity') in ['Critical', 'High'] else ("Medium" if f.get('severity') == "Medium" else "Low")
            fix_plan.append({
                'index': len(fix_plan) + 1,
                'type': vuln_type,
                'severity': f.get('severity', 'Low'),
                'effort': effort,
                'count': count
            })
    return fix_plan

def detect_language(content):
    content = content.strip()
    if RE_PYTHON.search(content):
        return 'PYTHON'
    if RE_JAVASCRIPT.search(content):
        return 'JAVASCRIPT'
    if RE_C_CPP.search(content):
        return 'C/C++'
    if RE_JAVA.search(content):
        return 'JAVA'
    if RE_HTML.search(content):
        return 'HTML'
    if RE_SQL.search(content):
        return 'SQL'
    return 'UNKNOWN'

def index(request):
    if request.method == 'POST':
        file_name = None
        uploaded_file_url = None
        language = 'UNKNOWN'

        if request.FILES.get('source_code'):
            myfile = request.FILES['source_code']
            fs = FileSystemStorage()
            filename = fs.save(myfile.name, myfile)
            uploaded_file_url = fs.url(filename)
            file_name = myfile.name
            
            _, ext = os.path.splitext(myfile.name)
            language = ext.lstrip('.').upper() or 'UNKNOWN'

        elif request.POST.get('pasted_code'):
            file_name = "Pasted Code Snippet"
            language = detect_language(request.POST.get('pasted_code'))

        if file_name:
            # Perform Analysis
            from .engine import AnalysisEngine
            engine = AnalysisEngine()
            
            # Read code content (handle file vs string)
            code_content = ""
            if request.FILES.get('source_code'):
                try:
                    # Reset pointer to read for analysis
                    myfile.seek(0)
                    code_content = myfile.read().decode('utf-8', errors='ignore')
                except Exception:
                    code_content = "Binary or unreadable file."
            elif request.POST.get('pasted_code'):
                code_content = request.POST.get('pasted_code')

            # Run Scan
            result = engine.scan(code_content)
            result = sanitize_report_result(result)
            
            # Save history for authenticated users
            if request.user.is_authenticated:
                AuditHistory.objects.create(
                    user=request.user,
                    filename=file_name,
                    language=language,
                    vuln_count=len(result['findings']),
                    severity=result['risk_level'],
                    report_data=result
                )

            fix_plan = _build_fix_plan(result)

            # Fetch recent history for sidebar
            recent_audits = []
            if request.user.is_authenticated:
                try:
                    recent_audits = AuditHistory.objects.filter(user=request.user).order_by('-timestamp')[:5]
                except Exception:
                    pass

            return render(request, 'auditor/result.html', {
                'file_name': file_name,
                'file_url': uploaded_file_url,
                'language': language,
                'result': result,
                'fix_plan': fix_plan,
                'saved_to_history': request.user.is_authenticated,
                'recent_audits': recent_audits
            })
    
    # Fetch recent history for sidebar
    recent_audits = []
    if request.user.is_authenticated:
        try:
            recent_audits = AuditHistory.objects.filter(user=request.user).order_by('-timestamp')[:5]
        except Exception:
            pass # DB might be offline

    return render(request, 'auditor/index.html', {'recent_audits': recent_audits})

def signup(request):
    if request.method == 'POST':
        form = SignUpForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            return redirect('auditor:index')
    else:
        form = SignUpForm()
    return render(request, 'auditor/signup.html', {'form': form})

@login_required
def history(request):
    audits_list = AuditHistory.objects.filter(user=request.user).order_by('-timestamp')
    paginator = Paginator(audits_list, 15) # Show 15 audits per page
    page_number = request.GET.get('page')
    audits = paginator.get_page(page_number)
    recent_audits = AuditHistory.objects.filter(user=request.user).order_by('-timestamp')[:5]
    return render(request, 'auditor/history.html', {'audits': audits, 'recent_audits': recent_audits})

def dataset_test(request):
    samples = []
    
    # Path to dataset
    # Try different locations
    possible_paths = [
        os.path.join(settings.BASE_DIR, 'vulnerability_datasets', 'all_c_cpp_release2.0.csv'),
        os.path.join(os.path.expanduser('~'), 'vulnerability_datasets', 'all_c_cpp_release2.0.csv'),
    ]
    
    csv_path = None
    for p in possible_paths:
        if os.path.exists(p):
            csv_path = p
            break
            
    if csv_path:
        try:
            # Read first few rows using pandas for robustness
            df = pd.read_csv(csv_path, nrows=50) 
            
            if 'files_changed' in df.columns:
                count = 0
                for _, row in df.iterrows():
                    if count >= 10: break
                    
                    try:
                        fc_str = row['files_changed']
                        if not isinstance(fc_str, str): continue
                        
                        # Extract patch content
                        patches = re.findall(r'"patch":\s*"(.*?)(?<!\\)"', fc_str, re.DOTALL)
                        
                        for patch in patches:
                            # Unescape
                            patch_content = patch.replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
                            
                            vuln_lines = []
                            fixed_lines = []
                            
                            for line in patch_content.split('\n'):
                                if line.startswith('-') and not line.startswith('---'):
                                    vuln_lines.append(line[1:].strip())
                                elif line.startswith('+') and not line.startswith('+++'):
                                    fixed_lines.append(line[1:].strip())
                            
                            if vuln_lines:
                                samples.append({
                                    'label': 1, # Vulnerable
                                    'code': "\n".join(vuln_lines)
                                })
                                count += 1
                                
                            if fixed_lines and count < 10:
                                samples.append({
                                    'label': 0, # Safe
                                    'code': "\n".join(fixed_lines)
                                })
                                count += 1
                                
                    except Exception:
                        continue
        except Exception as e:
            print(f"Error loading dataset: {e}")
            
    # Fallback if no CSV or empty
    if not samples:
        samples = [
            {'label': 1, 'code': 'void func(char *user_input) {\n    char buffer[10];\n    strcpy(buffer, user_input);\n}'},
            {'label': 0, 'code': 'void func(char *user_input) {\n    char buffer[10];\n    strncpy(buffer, user_input, sizeof(buffer) - 1);\n    buffer[sizeof(buffer) - 1] = 0;\n}'},
        ]
            
    return render(request, 'auditor/dataset_test.html', {'samples': samples})

@login_required
def report_detail(request, audit_id):
    audit = get_object_or_404(AuditHistory, id=audit_id, user=request.user)
    
    result = audit.report_data
    if not result:
        # Graceful fallback for older scans before JSON detailed reporting was introduced
        exec_summary = ""
        
        # Deduce a historical fallback score based on severity ranking
        fallback_score = 100
        if audit.severity in ['Critical', 'High']:
            fallback_score = 40
        elif audit.severity == 'Medium':
            fallback_score = 70
            
        result = {
            'risk_level': audit.severity,
            'score': fallback_score,
            'executive_summary': exec_summary,
            'details': {'static_score': 0, 'ml_score': 0, 'dl_score': 0},
            'findings': []
        }
        
        if audit.vuln_count > 0:
            result['findings'].append({
                'type': f'{audit.vuln_count} Historical Vulnerability Record(s)',
                'category': 'Legacy Data',
                'message': "This is an old report. The detailed vulnerability data (lines, severity types, code snippets) was not captured at the time.",
                'severity': audit.severity,
                'description': "This scan occurred before deep JSON reporting was enabled. The system only recorded that vulnerabilities were found, along with an overall risk level.",
                'remediation': "To view the specific flaws and AI recommendations, please start a new security audit on the original code file.",
                'line': 'N/A',
                'code_snippet': 'N/A'
            })

    result = sanitize_report_result(result)
    fix_plan = _build_fix_plan(result)

    # Fetch recent history for sidebar
    recent_audits = []
    if request.user.is_authenticated:
        try:
            recent_audits = AuditHistory.objects.filter(user=request.user).order_by('-timestamp')[:5]
        except Exception:
            pass

    return render(request, 'auditor/result.html', {
        'file_name': audit.filename,
        'file_url': None,
        'language': audit.language,
        'result': result,
        'fix_plan': fix_plan,
        'saved_to_history': True,
        'is_historical': True,
        'recent_audits': recent_audits
    })
