from django.contrib.auth import views as auth_views

from django.urls import include, path
from . import views
import configparser
config = configparser.ConfigParser()
config.read('core/static/core/navinfo.ini')

urlpatterns = [
    path('', views.index, name='index'),
    path('users/', include('django.contrib.auth.urls')),
    # FIX (CWE-307): use the throttled login view (per-account/IP lockout
    # after repeated failed attempts) instead of the stock LoginView, which
    # had no rate limiting at all (see core/views.py: ThrottledLoginView).
    path('users/login', views.ThrottledLoginView.as_view(extra_context = {'navinfo': config['DEFAULT']['BruteForce']})),
    path('users/changepass', views.changepass, name='changepass'),
    path('users/signup', views.signup, name='signup'),
    # FIX (minor correctness bug flagged by Semgrep: duplicate-name-assignment):
    # this url name was 'signup', colliding with the actual signup view above.
    path('users/profile', views.profile, name='profile'),
    path('utils/testconn', views.testconn, name='testconn'),
    path('utils/filerunner', views.filerunner, name='filerunner'),
    path('utils/userlookup', views.userlookup, name='userlookup'),
    path('utils/guestbook', views.guestbook, name='guestbook'),
]