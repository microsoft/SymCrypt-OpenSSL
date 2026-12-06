cmake_minimum_required(VERSION 3.13.0)

project(PqcKemTest)

add_executable(PqcKemTest PqcKemTest.c)
target_link_libraries(PqcKemTest PRIVATE OpenSSL::Crypto)
add_dependencies(PqcKemTest scossl_provider)
