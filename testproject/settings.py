"""Standalone harness for the django-audit-trail-events test suite (single database).

Everything (including the event tables) lives in the one ``default``
database via ``EVENT_DB_ALIAS = "default"`` — the single-database consumer
pattern. The ``event`` / ``event_migrate``
aliases exist but mirror ``default`` for tests. The dual-database router setup is exercised separately
under ``testproject.settings_split``.
"""
from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent

env = environ.Env()
environ.Env.read_env(BASE_DIR / ".env")

SECRET_KEY = "django-audit-trail-events-test-harness"
DEBUG = True
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    # The package under test — label stays "event" (load-bearing, see README).
    "django_events",
    # Harness app: minimal UUIDv7-pk user + factories, nothing else.
    "testproject.harness",
]

MIDDLEWARE = [
    # The package's own middleware: request-id + thread-local attribution.
    "django_events.middleware.RequestIDMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_events.middleware.AuditRequestMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

ROOT_URLCONF = "testproject.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

DATABASES = {
    "default": env.db("DATABASE_URL", default="postgres://postgres@localhost:5432/django_events"),
    # Aliases declared so the package tests can reference them; in
    # the single-DB harness they mirror the default test database.
    "event": env.db("EVENT_DATABASE_URL", default="postgres://postgres@localhost:5432/django_events"),
    "event_migrate": env.db("EVENT_MIGRATE_DATABASE_URL", default="postgres://postgres@localhost:5432/django_events"),
}
DATABASES["event"]["TEST"] = {"MIRROR": "default"}
DATABASES["event_migrate"]["TEST"] = {"MIRROR": "default"}

# The package's own knob: single-DB mode.
EVENT_DB_ALIAS = "default"
EVENT_SEAL_DELAY = 0  # the tests seal what they just recorded

# Consumer-declared tracking registry (empty in the harness — auth models
# are always registered by the package itself).
EVENT_TRACKED_MODELS = []

AUTH_USER_MODEL = "harness.User"
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework.authentication.SessionAuthentication",
    ),
}

LANGUAGE_CODE = "en-us"
TIME_ZONE = "Europe/Zurich"
USE_TZ = True
STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
