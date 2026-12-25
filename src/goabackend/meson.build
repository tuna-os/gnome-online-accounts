libgoa_backend_headers_built = []

libgoa_backend_sources = files(
  'goaauthflowbutton.c',
  'goaoauth2provider.c',
  'goaaccountgroup.c',
  'goaaccountgroupadd.c',
  'goaaccountpreset.c',
  'goabackendinit.c',
  'goadavclient.c',
  'goadavconfig.c',
  'goadiscovery.c',
  'goaewsclient.c',
  'goaexchangeprovider.c',
  'goagoogleprovider.c',
  'goaimapauthlogin.c',
  'goaimapsmtpprovider.c',
  'goamatrixauth.c',
  'goamatrixprovider.c',
  'goamailauth.c',
  'goamailclient.c',
  'goamailconfig.c',
  'goamsgraphprovider.c',
  'goaobjectskeletonutils.c',
  'goaowncloudprovider.c',
  'goaprovider.c',
  'goaproviderdialog.c',
  'goarestproxy.c',
  'goaserviceconfig.c',
  'goasmtpauth.c',
  'goasouplogger.c',
  'goautils.c',
  'goawebdavprovider.c',
)

enum_headers = files('goabackendenums.h')

headers = enum_headers + files(
  'goabackend.h',
  'goaprovider.h'
)

install_headers(
  headers,
  install_dir: join_paths(goa_pkgincludedir, 'goabackend')
)

enum_sources = gnome.mkenums_simple(
  'goabackendenumtypes',
  body_prefix: '#include <glib-object.h>',
  sources: enum_headers,
  install_header: true,
  install_dir: join_paths(goa_pkgincludedir, 'goabackend')
)

libgoa_backend_headers_built += enum_sources[1]
libgoa_backend_sources += enum_sources

priv_enum_sources = gnome.mkenums_simple(
  'goabackendenumtypes-priv',
  body_prefix: '#include <glib-object.h>',
  sources: [
    'goabackendenums-priv.h',
    'goaproviderdialog.h',
  ],
  install_header: false,
)

libgoa_backend_headers_built += priv_enum_sources[1]
libgoa_backend_sources += priv_enum_sources

incs = common_incs

deps = [
  gtk_dep,
  json_glib_dep,
  libadwaita_dep,
  libgoa_dep,
  libsecret_dep,
  libsoup_dep,
  libxml_dep,
  rest_dep,
]

cflags = [
  '-DG_LOG_DOMAIN="GoaBackend"',
  '-DGOA_API_IS_SUBJECT_TO_CHANGE',
  '-DGOA_BACKEND_COMPILATION',
  '-DGOA_CONF_FILENAME="@0@"'.format(join_paths(get_option('sysconfdir'), 'goa.conf')),
  '-DPACKAGE_LOCALE_DIR="@0@"'.format(goa_localedir),
]

if enable_fedora
  libgoa_backend_sources += files('goakerberosprovider.c')
  libgoa_backend_sources += files('goafedoraprovider.c')
elif enable_kerberos
  libgoa_backend_sources += files('goakerberosprovider.c')
endif

if enable_fedora or enable_kerberos
  libgoa_backend_sources += identity_dbus_sources + identity_error_sources
  incs += goaidentity_inc
  deps += [gcr_dep]
endif

if enable_mail_oauth
  libgoa_backend_sources += files('goamailoauth.c', 'goamailoauthprovider.c')
endif

if enable_icloud
  libgoa_backend_sources += files('goaicloud.c', 'goaicloudprovider.c')
endif

if enable_tuta
  libgoa_backend_sources += files('goatutahelper.c', 'goatutaprovider.c')
endif

libgoa_backend = shared_library(
  goa_backend_api_name,
  libgoa_backend_sources,
  version: goa_backend_libversion,
  include_directories: incs,
  dependencies: deps,
  c_args: cflags,
  install: true
)

libgoa_backend_dep = declare_dependency(
  sources: libgoa_backend_headers_built,
  include_directories: src_inc,
  dependencies: [gtk_dep, libgoa_dep],
  link_with: libgoa_backend
)

meson.override_dependency(goa_backend_api_name, libgoa_backend_dep)

# The Matrix provider's protocol half, tested on its own: offline cases
# always, and a live homeserver when GOA_MATRIX_TEST_SERVER is set.
test_matrix_auth = executable(
  'test-matrix-auth',
  files('test-matrix-auth.c', 'goamatrixauth.c'),
  include_directories: incs,
  dependencies: [gio_dep, json_glib_dep, libsoup_dep],
  c_args: cflags,
  install: false,
)
test('matrix-auth', test_matrix_auth, env: ['G_DEBUG=fatal-warnings'], timeout: 120)

# The mail provider's protocol half, against a fake authorization server.
# Built whether or not the provider is.
test_mail_oauth = executable(
  'test-mail-oauth',
  files('test-mail-oauth.c', 'goamailoauth.c', 'goamatrixauth.c'),
  include_directories: incs,
  dependencies: [gio_dep, json_glib_dep, libsoup_dep],
  c_args: cflags,
  install: false,
)
test('mail-oauth', test_mail_oauth, env: ['G_DEBUG=fatal-warnings'], timeout: 120)

# The iCloud provider's addresses and password check, against a fake CalDAV
# server. Built whether or not the provider is.
test_icloud = executable(
  'test-icloud',
  files('test-icloud.c', 'goaicloud.c'),
  include_directories: incs,
  dependencies: [libgoa_dep, gio_dep, libsoup_dep],
  c_args: cflags,
  install: false,
)
test('icloud', test_icloud, env: ['G_DEBUG=fatal-warnings'], timeout: 120)

# Discovery from one address, against a fake resolver and fake https servers.
test_discovery = executable(
  'test-discovery',
  files('test-discovery.c', 'goadiscovery.c'),
  include_directories: incs,
  dependencies: [gio_dep, json_glib_dep, libsoup_dep, libxml_dep],
  c_args: cflags,
  install: false,
)
test('discovery', test_discovery, env: ['G_DEBUG=fatal-warnings'], timeout: 120)

# The account group's logic, against fake add and remove functions.
test_account_group = executable(
  'test-account-group',
  files('test-account-group.c', 'goaaccountgroup.c'),
  include_directories: incs,
  dependencies: [libgoa_dep, gio_dep, libsoup_dep],
  c_args: cflags,
  install: false,
)
test('account-group', test_account_group, env: ['G_DEBUG=fatal-warnings'], timeout: 120)

# The presets of the group's add flows, with fake providers in place of the
# real ones, so no display.
test_account_preset = executable(
  'test-account-preset',
  files('test-account-preset.c', 'goaaccountgroup.c', 'goaaccountgroupadd.c',
        'goaaccountpreset.c', 'goamatrixauth.c'),
  include_directories: incs,
  dependencies: [libgoa_dep, gtk_dep, gio_dep, json_glib_dep, libsoup_dep],
  c_args: cflags,
  install: false,
)
test('account-preset', test_account_preset, env: ['G_DEBUG=fatal-warnings'], timeout: 120)

# The real providers' add flows with a preset, their dialogs driven on an X
# server of their own against fake servers. Skipped without a display or
# dbus-daemon.
if enable_mail_oauth and enable_ms_graph
  test_preset_dialog = executable(
    'test-preset-dialog',
    files('test-preset-dialog.c'),
    include_directories: incs,
    dependencies: [libgoa_backend_dep, libadwaita_dep, libsoup_dep, json_glib_dep],
    c_args: cflags,
    export_dynamic: true,
    install: false,
  )
  xvfb_run = find_program('xvfb-run', required: false)
  preset_dialog_env = ['GTK_A11Y=none', 'GSK_RENDERER=cairo']
  if xvfb_run.found()
    test('preset-dialog', xvfb_run, args: ['-a', test_preset_dialog], env: preset_dialog_env,
         is_parallel: false, timeout: 240)
  else
    test('preset-dialog', test_preset_dialog, env: preset_dialog_env, is_parallel: false, timeout: 240)
  endif
endif

# The client of the unofficial Tuta SDK's helper, against a fake helper. It is
# built whether or not the provider is.
test_tuta_helper = executable(
  'test-tuta-helper',
  files('test-tuta-helper.c', 'goatutahelper.c'),
  include_directories: incs,
  dependencies: [gio_dep, json_glib_dep],
  c_args: cflags,
  install: false,
)
test('tuta-helper', test_tuta_helper,
  args: [files('test-tuta-helper.py')],
  env: ['G_DEBUG=fatal-warnings'],
  timeout: 120,
)

pkg.generate(
  libraries: libgoa_backend,
  version: goa_version,
  name: 'Goa Backends',
  description: 'Backends for GNOME Online Accounts Library',
  filebase: goa_backend_api_name,
  subdirs: goa_api_name,
  requires: [goa_api_name, 'gtk4', 'libadwaita-1'],
  variables: 'exec_prefix=${prefix}'
)

executable('goa-oauth2-handler',
  'goaoauth2handler.c',
  dependencies: [
    glib_dep,
    gio_dep,
  ],
  c_args: [
    '-DG_LOG_DOMAIN="@0@"'.format('goa-oauth2-handler'),
  ],
  include_directories: common_incs,
  install: true,
  install_dir: goa_libexecdir,
)
