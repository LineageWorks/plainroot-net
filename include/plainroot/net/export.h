/**
 * @file
 * @brief Symbol visibility annotations for the Net shared library.
 */

#ifndef PLAINROOT_NET_EXPORT_H
#define PLAINROOT_NET_EXPORT_H

#if defined _WIN32 || defined __CYGWIN__
#if defined(PLAINROOT_NET_BUILD)
#define PLAINROOT_NET_API __declspec(dllexport)
#else
#define PLAINROOT_NET_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define PLAINROOT_NET_API __attribute__((visibility("default")))
#else
#define PLAINROOT_NET_API
#endif

#endif
