# Repository-owned package builds

`packages.json` uses schema 2. `find_package(snodec 7.0.0 REQUIRED COMPONENTS ...)`
in `CMakeLists.txt` accepts SNode.C 7.0.0 and later 7.x releases, matching the
declared range `>=7.0.0,<8.0.0`. Selection uses the latest eligible release.
The existing family dependency lists are unchanged; Rocky 9 adds its compiler
through `rpm@rocky-9` and the native hook activates it.

The chain supplies tagged source and submodules in `SOURCE_DIR`, CI assets in
`CI_DIR`, and exact dependency selections in `DEPENDENCIES_JSON`. The native hook
overrides CPack's project configuration with `$CI_DIR/package/config.cmake`, so a
packaging correction can build the unchanged tag. Local CPack uses that same
configuration file. Client development packages retain their existing dependency
names and record the exact SNode.C version/revision used by the wave;
server development packages retain their exact matching client dependency.

## Test selection

Both CMake switches default to `OFF`. DEB and RPM hooks set
`-DBUILD_PACKAGING_TESTS=ON -DBUILD_DEVELOPMENT_TESTS=OFF` and run the entire
selected suite with `ctest --no-tests=error --output-on-failure`. An older
source without the packaging selector needs its matching CI revision.
