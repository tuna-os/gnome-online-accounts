name = 'goa-daemon'

sources = files(
  'goadaemon.c',
  'main.c'
)

deps = [
  libgoa_backend_dep,
  rest_dep
]

cflags = [
  '-DG_LOG_DOMAIN="@0@"'.format(name),
  '-DGOA_API_IS_SUBJECT_TO_CHANGE',
  '-DGOA_BACKEND_API_IS_SUBJECT_TO_CHANGE',
  '-DGOA_BACKEND_COMPILATION',
  '-DPACKAGE_LOCALE_DIR="@0@"'.format(goa_localedir),
]

goa_daemon = executable(
  name,
  sources,
  include_directories: common_incs,
  dependencies: deps,
  c_args: cflags,
  install: true,
  install_dir: goa_libexecdir
)

# Skipped when dbus-run-session, gdbus or gnome-keyring-daemon is missing.
python3 = find_program('python3', required: false)
if enable_owncloud and python3.found()
  test(
    'nextcloud-remove',
    python3,
    args: [files('test-nextcloud-remove.py'), goa_daemon],
    timeout: 120,
  )
endif

# Skipped likewise.
if enable_mail_oauth and python3.found()
  test(
    'mail-oauth-daemon',
    python3,
    args: [files('test-mail-oauth-daemon.py'), goa_daemon],
    timeout: 240,
  )
endif
