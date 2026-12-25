name = 'goa-daemon'

sources = files(
  'goacallerfilter.c',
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
  '-DADMIN_GRANTS_DIR="@0@"'.format(goa_sysconfdir / 'goa-1.0' / 'sandbox-grants.d'),
  '-DSHIPPED_GRANTS_DIR="@0@"'.format(goa_datadir / 'goa-1.0' / 'sandbox-grants.d'),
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

if enable_icloud and python3.found()
  test(
    'icloud-daemon',
    python3,
    args: [files('test-icloud-daemon.py'), goa_daemon],
    timeout: 120,
  )
endif

# Only against the fake helper: it must not reach Tuta.
if enable_tuta and python3.found() and get_option('tuta_helper').endswith('test-tuta-helper.py')
  test(
    'tuta-daemon',
    python3,
    # The second path is GOA_CONF_FILENAME, as src/goabackend builds it.
    args: [files('test-tuta-daemon.py'), goa_daemon, join_paths(get_option('sysconfdir'), 'goa.conf')],
    # It writes that file, which the other tests' goa-daemons read too.
    is_parallel: false,
    timeout: 240,
  )

  # The provider's dialog, on an X server of its own: skipped without xvfb-run.
  test_tuta_dialog = executable(
    'test-tuta-dialog',
    files('test-tuta-dialog.c'),
    include_directories: common_incs,
    dependencies: [libgoa_backend_dep, libadwaita_dep],
    c_args: [
      '-DGOA_API_IS_SUBJECT_TO_CHANGE',
      '-DGOA_BACKEND_API_IS_SUBJECT_TO_CHANGE',
      '-DGOA_BACKEND_COMPILATION',
    ],
    install: false,
  )
  test(
    'tuta-dialog',
    python3,
    args: [files('test-tuta-daemon.py'), goa_daemon, join_paths(get_option('sysconfdir'), 'goa.conf'),
           test_tuta_dialog],
    is_parallel: false,
    timeout: 240,
  )
endif

# The caller filter on a private bus, with a fake /proc. It needs dbus-daemon.
test_caller_filter = executable(
  'test-caller-filter',
  files('test-caller-filter.c', 'goacallerfilter.c'),
  include_directories: common_incs,
  dependencies: [libgoa_dep, gio_unix_dep],
  c_args: [
    '-DG_LOG_DOMAIN="@0@"'.format(name),
    '-DGOA_API_IS_SUBJECT_TO_CHANGE',
    '-DSHIPPED_GRANTS_DIR="@0@"'.format(meson.project_source_root() / 'data' / 'sandbox-grants.d'),
  ],
)
test('caller-filter', test_caller_filter, env: ['G_DEBUG=fatal-warnings'], timeout: 120)
