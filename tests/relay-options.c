/* Packet-level regression tests; no root privileges or network needed. */
#define main dhcp_helper_main
#define VERSION "test"
#include "../dhcp-helper.c"
#undef main
#include <assert.h>

static struct dhcp_packet *fixture(size_t capacity)
{
  struct dhcp_packet *p = calloc(1, capacity);
  unsigned char *o = (unsigned char *)(p + 1);
  assert(p);
  memcpy(o, "\143\202\123\143\065\001\001\377", 8);
  return p;
}

/* Client -> relay A -> relay B -> relay C -> server. Each relay has its
   own return-interface cache, just as separate daemon processes do. */
static void test_multiple_relays(void)
{
  size_t cap = 244;
  ssize_t len = cap, forwarded_len;
  struct dhcp_packet *p = fixture(cap);
  struct interface *first = NULL, *second = NULL, *third = NULL;
  struct in_addr client_link, transit_b, transit_c;
  unsigned char forwarded[252];
  unsigned char *o;

  assert(inet_pton(AF_INET, "192.0.2.1", &client_link) == 1);
  assert(inet_pton(AF_INET, "198.51.100.1", &transit_b) == 1);
  assert(inet_pton(AF_INET, "203.0.113.1", &transit_c) == 1);
  p->op = BOOTREQUEST;
  assert(relay_request(&p, &cap, &len, client_link, 1, &first, 7));
  assert(first && first->index == 7);
  assert(first->addr.s_addr == client_link.s_addr);
  assert(p->giaddr.s_addr == client_link.s_addr);
  forwarded_len = len;
  assert(len == sizeof(forwarded));
  memcpy(forwarded, p, len);

  /* Exercise the same request function used by main, not a simulated
     bypass of Option 82 processing. Subsequent link addresses differ. */
  assert(relay_request(&p, &cap, &len, transit_b, 1, &second, 8));
  assert(len == forwarded_len && memcmp(p, forwarded, len) == 0);
  assert(second == NULL); /* reply goes to A, not to a client on B */
  assert(relay_request(&p, &cap, &len, transit_c, 1, &third, 9));
  assert(len == forwarded_len && memcmp(p, forwarded, len) == 0);
  assert(third == NULL);
  /* A relay without -a must also preserve the existing information. */
  assert(relay_request(&p, &cap, &len, transit_b, 0, &second, 8));
  assert(memcmp(p, forwarded, len) == 0);

  /* At the server, both subnet selectors still identify the client link. */
  o = (unsigned char *)(p + 1);
  assert(memcmp(o + 7, "\122\006\005\004", 4) == 0);
  assert(memcmp(o + 11, &client_link.s_addr, 4) == 0);
  assert(p->giaddr.s_addr == client_link.s_addr);
  /* Returning the request to A is a loop and must be rejected. */
  assert(!relay_request(&p, &cap, &len, client_link, 1, &first, 7));
  assert(memcmp(p, forwarded, len) == 0);

  /* The server addresses its reply directly to A using giaddr. A uses
     its cached client interface and removes Option 82 for the client. */
  p->op = BOOTREPLY;
  assert(first->addr.s_addr == p->giaddr.s_addr && first->index == 7);
  assert(relay_options(&p, &cap, &len, p->giaddr, 1));
  assert(o[7] == 255 && o[8] == 0);
  assert(p->giaddr.s_addr == client_link.s_addr);
  free(first);
  free(p);
}

int main(void)
{
  size_t cap = 244;
  ssize_t len = cap;
  struct dhcp_packet *p = fixture(cap);
  struct in_addr link;
  unsigned char *o;
  assert(inet_pton(AF_INET, "192.0.2.1", &link) == 1);
  assert(relay_options(&p, &cap, &len, link, 0));
  assert(len == 252 && cap == 252);
  o = (unsigned char *)(p + 1);
  assert(memcmp(o + 7, "\122\006\005\004", 4) == 0);
  assert(memcmp(o + 11, &link.s_addr, 4) == 0 && o[15] == 255);
  assert(!relay_options(&p, &cap, &len, link, 0)); /* forged/duplicate */
  assert(relay_options(&p, &cap, &len, link, 1));
  assert(o[7] == 255 && o[8] == 0);
  free(p);

  cap = 548; len = cap; p = fixture(cap);
  assert(relay_options(&p, &cap, &len, link, 0));
  assert(len == 548 && cap == 548); /* reuse padding */
  free(p);

  cap = 244; len = 236; p = fixture(cap);
  assert(relay_options(&p, &cap, &len, link, 0)); /* BOOTP unchanged */
  assert(len == 236);
  len = 244; o = (unsigned char *)(p + 1);
  o[5] = 255; /* truncated option */
  assert(!relay_options(&p, &cap, &len, link, 0));
  o[5] = 1; o[7] = 0; /* missing END */
  assert(!relay_options(&p, &cap, &len, link, 0));
  free(p);

  cap = 248; len = cap; p = fixture(cap);
  o = (unsigned char *)(p + 1);
  memcpy(o + 4, "\064\001\003\377", 4); /* overload file and sname */
  memcpy(p->file, "\122\006\005\004\300\000\002\001\377", 9);
  memcpy(p->sname, "\122\000\377", 3);
  assert(!relay_options(&p, &cap, &len, link, 0));
  assert(relay_options(&p, &cap, &len, link, 1));
  assert(p->file[0] == 255 && p->sname[0] == 255);
  assert(relay_options(&p, &cap, &len, link, 0));
  free(p);
  test_multiple_relays();
  puts("relay option tests passed (including three-relay chain)");
  return 0;
}
