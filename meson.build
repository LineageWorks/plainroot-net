project(
  'plainroot-net', ['c', 'cpp'],
  version: '0.1.0',
  license: 'LGPL-3.0-or-later',
  license_files: ['LICENSE', 'COPYING'],
  meson_version: '>= 1.3.0',
  default_options: [
    'warning_level=3',
    'c_std=c11',
    'cpp_std=c++23',
    'default_library=shared',
  ],
)

curl_dep = dependency('libcurl', version: '>= 7.85.0', method: 'pkg-config')
public_inc = include_directories('include')

net_library = library(
  'plainroot-net',
  'src/net.cpp',
  include_directories: public_inc,
  dependencies: [curl_dep],
  cpp_args: ['-DPLAINROOT_NET_BUILD', '-fvisibility-inlines-hidden'],
  gnu_symbol_visibility: 'hidden',
  version: meson.project_version(),
  soversion: '0',
  link_args: ['-Wl,--version-script=' +
    (meson.current_source_dir() / 'plainroot-net.map')],
  link_depends: files('plainroot-net.map'),
  install: true,
)

install_headers(
  'include/plainroot/net/export.h',
  'include/plainroot/net/net.h',
  subdir: 'plainroot/net',
)

pkg = import('pkgconfig')
pkg.generate(
  net_library,
  name: 'plainroot-net',
  description: 'Bounded asynchronous HTTP transport for PlainrootDE',
  version: meson.project_version(),
  subdirs: '.',
  requires_private: [curl_dep],
)

net_test = executable(
  'test-plainroot-net',
  'tests/test_net.cpp',
  include_directories: [public_inc, include_directories('src')],
  link_with: net_library,
  build_by_default: get_option('build_tests'),
)
test(
  'HTTP transport contract',
  net_test,
  timeout: 30,
  env: ['LD_LIBRARY_PATH=' + meson.current_build_dir()],
)

c_api_test = executable(
  'test-plainroot-net-c-api',
  'tests/test_c_api.c',
  include_directories: public_inc,
  link_with: net_library,
  build_by_default: get_option('build_tests'),
)
test(
  'C ABI smoke test',
  c_api_test,
  timeout: 10,
  env: ['LD_LIBRARY_PATH=' + meson.current_build_dir()],
)
