#!/usr/bin/perl
# Short TCP connections for scripts/bench.sh. Each connection is opened,
# waits until the server closes it and is closed: SYN, SYN-ACK and a FIN
# each way per connection.
#   conn.pl serve <port>              accepts and closes at once (IPv4 and IPv6)
#   conn.pl connect <addr> <port> <n> prints "<µs per connection> <failed>"
use strict;
use warnings;
use Socket qw(:addrinfo AF_INET6 SOCK_STREAM SOL_SOCKET SO_REUSEADDR
  IPPROTO_IPV6 IPV6_V6ONLY IN6ADDR_ANY pack_sockaddr_in6);
use Time::HiRes qw(time);

my $mode = shift // '';
if ($mode eq 'serve') {
    my $port = shift or die "usage: conn.pl serve <port>\n";
    socket(my $s, AF_INET6, SOCK_STREAM, 0) or die "socket: $!\n";
    setsockopt($s, SOL_SOCKET, SO_REUSEADDR, 1) or die "SO_REUSEADDR: $!\n";
    setsockopt($s, IPPROTO_IPV6, IPV6_V6ONLY, 0) or die "IPV6_V6ONLY: $!\n";
    bind($s, pack_sockaddr_in6($port, IN6ADDR_ANY)) or die "bind: $!\n";
    listen($s, 1024) or die "listen: $!\n";
    while (1) {
        accept(my $c, $s) or next;
        close $c;
    }
}
elsif ($mode eq 'connect') {
    my ($addr, $port, $n) = @ARGV;
    die "usage: conn.pl connect <addr> <port> <n>\n" unless $n;
    my ($err, $ai) = getaddrinfo($addr, $port,
        { socktype => SOCK_STREAM, flags => AI_NUMERICHOST });
    die "$addr: $err\n" if $err;
    my $failed = 0;
    my $start = time;
    for (1 .. $n) {
        socket(my $s, $ai->{family}, SOCK_STREAM, 0) or die "socket: $!\n";
        if (connect($s, $ai->{addr})) {
            1 while sysread($s, my $buf, 1);
        } else {
            $failed++;
        }
        close $s;
    }
    printf "%.1f %d\n", (time - $start) * 1e6 / $n, $failed;
}
else {
    die "usage: conn.pl serve <port> | connect <addr> <port> <n>\n";
}
