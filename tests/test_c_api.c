#include <plainroot/net/net.h>

#include <stdio.h>

int main(void) {
  plainroot_net_client *client = NULL;
  if (plainroot_net_client_create_v1(NULL, &client) != PLAINROOT_NET_OK ||
      client == NULL) {
    fputs("plainroot-net C API: client creation failed\n", stderr);
    return 1;
  }

  if (plainroot_net_client_notification_fd_v1(client) < 0) {
    fputs("plainroot-net C API: notification fd unavailable\n", stderr);
    (void)plainroot_net_client_release_v1(client);
    return 1;
  }

  if (plainroot_net_client_release_v1(client) != PLAINROOT_NET_OK) {
    fputs("plainroot-net C API: client release failed\n", stderr);
    return 1;
  }

  puts("plainroot-net C ABI: passed");
  return 0;
}
