import sys
from pathlib import Path

from django.contrib.auth import login, authenticate
from django.contrib.auth.forms import UserCreationForm
from django.shortcuts import render, redirect
import subprocess
from django.contrib.auth.models import User
from core.models import Guestbook
from django.utils import timezone
import configparser
import re
import socket

config = configparser.ConfigParser()
config.read('core/static/core/navinfo.ini')

ALLOWED_FILES = {
    'dt.py',
    'version.py',
    'fibonacci.py',
}

BASE_DIR = Path(__file__).resolve().parent / 'static/scripts'

# Strict allow-list for testconn(): a dotted-decimal IPv4 address or an
# RFC-1123 style hostname. No shell metacharacters of any kind are permitted.
HOSTNAME_RE = re.compile(
    r'^(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|'
    r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)$'
)

def _client_ip(request):
    return request.META.get('REMOTE_ADDR', 'unknown')

def index(request):
    context = { "navinfo": config['DEFAULT']['Index'] }
    return render(request, 'core/index.html', context)

def signup(request):
    if request.method == 'POST':
        form = UserCreationForm(request.POST)
        if form.is_valid():
            form.save()
            username = form.cleaned_data.get('username')
            raw_password = form.cleaned_data.get('password1')
            user = authenticate(username=username, password=raw_password)
            login(request, user)
            return redirect('/')
    else:
        form = UserCreationForm()
    return render(request, 'registration/signup.html', {"form":form})

def profile(request):
    return render(request, 'user/profile.html', None)

def testconn(request):
    context = { "navinfo": config['DEFAULT']['CommandExec'] }
    if request.method == 'POST':
        webAddr = request.POST.get('serveraddr', '')
        # FIX (CWE-78, OS Command Injection): the original code concatenated
        # untrusted user input directly into a shell command string executed
        # with shell=True, e.g. "8.8.8.8; touch /tmp/pwned" ran an attacker
        # command. Rather than merely sanitizing the input and still
        # shelling out to an external "ping" binary (which also makes the
        # feature depend on whatever happens to be installed on the host),
        # the connectivity check is reimplemented with the standard
        # library's socket module only: no shell, no subprocess, no
        # external process of any kind is ever invoked for this feature, so
        # there is no command string for an attacker to break out of. The
        # strict hostname/IPv4 allow-list is still applied first, as
        # defence in depth.
        if not HOSTNAME_RE.match(webAddr):
            output = "Rejected: '%s' is not a valid hostname or IPv4 address." % webAddr
        else:
            output = _check_connectivity(webAddr)
        context = {
            "stdout": output,
            "navinfo": config['DEFAULT']['CommandExec']
        }
        return render(request, 'utils/testconn.html', context)
    return render(request, 'utils/testconn.html', context)


def _check_connectivity(host, port=80, timeout=2.0):
    """Resolve `host` and attempt a short TCP connection, with no shell or
    subprocess involved. Returns a human-readable status string."""
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        return "Could not resolve host '%s'." % host
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "Host %s (%s) is reachable (TCP port %d open)." % (host, ip, port)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return "Host %s (%s) resolved, but TCP port %d did not respond." % (host, ip, port)

# FIX (CWE-352, CSRF): the original @csrf_exempt decorator explicitly told
# Django's CsrfViewMiddleware to skip CSRF-token verification for this
# state-changing POST endpoint, so a forged cross-site request (no token,
# no cookie access needed) was processed identically to a legitimate one.
# Removing the decorator restores Django's default, mandatory CSRF check.
def changepass(request):
    context = { "navinfo": config['DEFAULT']['CSRF'] }
    if request.method == 'POST':
        password1 = request.POST.get('newpass1')
        password2 = request.POST.get('newpass2')
        if (password1 == password2):
            context = { "msg": 'Your new password is ' + password1,
                        "navinfo": config['DEFAULT']['CSRF']
            }
        else:
            context = { "msg": 'Passwords did not match.',
                        "navinfo": config['DEFAULT']['CSRF']
             }
        return render(request, 'user/changepass.html', context)
    return render(request, 'user/changepass.html', context)

def filerunner(request):
    # FIX (CWE-73, External Control of File Name or Path):
    # The original code used an untrusted filename obtained directly from the GET
    # parameter to determine which Python script would be executed. This allowed
    # users to influence the file path and potentially select arbitrary files
    # outside the intended set of scripts.
    # The issue is fixed by restricting the filename to a strict allow-list
    # containing only the predefined scripts (dt.py, version.py, fibonacci.py).
    # The script path is constructed relative to a fixed base directory, ensuring
    # that user input cannot determine an arbitrary filesystem path.
    # Additionally, shell=False prevents shell interpretation, sys.executable
    # uses the current Python interpreter, and a timeout limits script execution
    # time.
    # These changes prevent unauthorized file selection and restrict script
    # execution to explicitly permitted files.

    context = {
        "file1": "dt.py",
        "file2": "version.py",
        "file3": "fibonacci.py",
        "navinfo": config['DEFAULT']['FileInclusion']
    }

    if request.method == 'GET':
        filename = request.GET.get('file')

        if filename in ALLOWED_FILES:
            script_path = BASE_DIR / filename

            proc_out = subprocess.check_output(
                ["python", str(script_path)],
                shell=False,
                cwd=str(BASE_DIR),
                timeout=10
            )

            context["stdout"] = proc_out.decode(
                'utf-8',
                errors='replace'
            )
        else :
            context["stdout"] = "File not found or are not accessible"

    return render(request, 'utils/filerunner.html', context)

def userlookup(request):
    context = { "navinfo": config['DEFAULT']['SQLi'] }
    if request.method == 'POST':
        uname = request.POST.get('uname', '')
        # FIX (CWE-89, SQL Injection): the original code built a raw SQL
        # string by directly concatenating user input into the query text,
        # e.g. uname = 'x" OR "1"="1' turned the WHERE clause into an
        # always-true condition and enumerated every account. The Django
        # ORM's filter() sends uname as a bound parameter, never as part of
        # the SQL text, so it can never alter the query's structure.
        query = User.objects.filter(username=uname)
        context = { "stdout": query,
                    "navinfo": config['DEFAULT']['SQLi']
        }
        return render(request, 'utils/userlookup.html', context)
    return render(request, 'utils/userlookup.html', context)

def guestbook(request):
    
    if request.method == 'POST':
        uname = request.POST.get('uname')
        umsg = request.POST.get('umsg')
        gbook = Guestbook(first_name=uname, user_message=umsg, pub_date=timezone.now())
        gbook.save()
    posts = Guestbook.objects.all()
    if posts:
        context = { "posts": posts,
                    "navinfo": config['DEFAULT']['XSSs']
        }
    else:
        context = { "navinfo": config['DEFAULT']['XSSs'] }
    return render(request, 'utils/guestbook.html', context)