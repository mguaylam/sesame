cargo = find_program('cargo')

cargo_options = [
  '--manifest-path', meson.project_source_root() / 'Cargo.toml',
  '--target-dir', meson.project_build_root() / 'target',
  '--locked',
  '--offline',
]

if get_option('buildtype') == 'debug'
  rust_target = 'debug'
else
  cargo_options += ['--release']
  rust_target = 'release'
endif

cargo_env = [
  'CARGO_HOME=' + meson.project_build_root() / 'cargo-home',
  'SESAME_APP_ID=' + application_id,
  'SESAME_VERSION=' + meson.project_version(),
  'SESAME_GETTEXT_PACKAGE=' + gettext_package,
  'SESAME_LOCALEDIR=' + localedir,
  'SESAME_RESOURCES_FILE=' + pkgdatadir / 'resources.gresource',
]

custom_target(
  'cargo-build',
  build_by_default: true,
  build_always_stale: true,
  output: meson.project_name(),
  console: true,
  install: true,
  install_dir: bindir,
  depends: resources,
  command: [
    'env', cargo_env,
    cargo, 'build', cargo_options,
    '&&',
    'cp', meson.project_build_root() / 'target' / rust_target / meson.project_name(), '@OUTPUT@',
  ],
)

test(
  'cargo-test',
  cargo,
  args: ['test', '--workspace', cargo_options],
  env: cargo_env,
  timeout: 600,
)
