dbus_ifaces = files('dbus-interfaces.xml')
# TunaOS addition: only a build with the Tuta provider has its interface.
if enable_tuta
  dbus_ifaces += files('tuta-dbus-interfaces.xml')
endif

subdir('icons')

if enable_goabackend
  services = ['org.gnome.OnlineAccounts.service']
  if enable_kerberos
    services += 'org.gnome.Identity.service'
  endif

  service_conf = configuration_data()
  service_conf.set('libexecdir', goa_libexecdir)

  foreach service: services
    configure_file(
      input: service + '.in',
      output: service,
      configuration: service_conf,
      install: true,
      install_dir: dbus_service_dir
    )
  endforeach

  oauth2_schemes = ['x-scheme-handler/goa-oauth2']
  if enable_google
    parts = google_client_id.split('.')
    reversed = []
    foreach part : parts
      reversed = [part] + reversed
    endforeach
    google_scheme = '.'.join(reversed)
    oauth2_schemes += 'x-scheme-handler/@0@'.format(google_scheme)
  endif

  handler_conf = configuration_data()
  handler_conf.set('libexecdir', goa_libexecdir)
  handler_conf.set('oauth2_schemes', ';'.join(oauth2_schemes))
  configure_file(
    input: 'org.gnome.OnlineAccounts.OAuth2.desktop.in',
    output: 'org.gnome.OnlineAccounts.OAuth2.desktop',
    configuration: handler_conf,
    install: true,
    install_dir: goa_datadir / 'applications'
  )
endif

# What a sandboxed app may get credentials for (src/daemon/goacallerfilter.c).
if enable_goabackend
  install_data(
    'sandbox-grants.d/co.hyprlab.Hylki.conf',
    'sandbox-grants.d/org.gnome.Evolution.conf',
    'sandbox-grants.d/org.gnome.Geary.conf',
    'sandbox-grants.d/org.tunaos.lifafa.conf',
    install_dir: goa_datadir / 'goa-1.0' / 'sandbox-grants.d',
  )
endif

daemon_conf = configuration_data()
daemon_conf.set('libexecdir', goa_libexecdir)
i18n.merge_file(
  input:
    configure_file(
      input: 'org.gnome.goa-daemon.desktop.in',
      output: 'org.gnome.goa-daemon.desktop.tmp',
      configuration: daemon_conf,
    ),
  output: 'org.gnome.goa-daemon.desktop',
  type: 'desktop',
  po_dir: join_paths(meson.project_source_root(), 'po'),
  install: true,
  install_dir: join_paths(goa_datadir, 'applications')
)
