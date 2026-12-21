# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_wanderlan_global_optspecs
    string join \n socket= net= mouse h/help V/version
end

function __fish_wanderlan_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_wanderlan_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_wanderlan_using_subcommand
    set -l cmd (__fish_wanderlan_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c wanderlan -n "__fish_wanderlan_needs_command" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_needs_command" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_needs_command" -l mouse -d 'Enable mouse support in the terminal UI'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -s V -l version -d 'Print version'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "status" -d 'Show the state of this site and its peers'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "check" -d 'Check this site for monitoring (Nagios, Icinga, a systemd timer): a line OK, WARNING or CRITICAL with what is wrong, then a line per problem. Exit code 0 (OK), 1 (WARNING), 2 (CRITICAL: also a daemon that does not run or answer), 3 (UNKNOWN: no permission, no such network, wrong arguments)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "validate" -d 'Check a network.toml (and optionally a local.toml) for errors'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "apply" -d 'Apply a configuration; it is rolled back unless confirmed in time'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "confirm" -d 'Make the pending change permanent'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "rollback" -d 'Revert the pending change now'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "init" -d 'Write an example network.toml and local.toml'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "export" -d 'Print the running network.toml (on a client: its part of the network)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "vlan" -d 'Show the live traffic of one VLAN on every port of this site and the MAC addresses in it'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "macs" -d 'Show the learned MAC addresses with the IP addresses, names and vendors of the devices, grouped by VLAN'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "unblock" -d 'Re-enable a port shut down by the loop guard (a confirmed change does that too)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "log" -d 'Show the event log'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "probe" -d 'Measure the path MTU to all peers now'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "perf" -d 'Look at what limits the throughput of this box: the load of the cores (with WireGuard\'s workers), the receive and send queues, packet sockets that copy every sent packet, the path MTU, connection tracking. Best during a transfer between devices behind the trunks'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "kernel" -d 'Check what this kernel has for wanderlan: whether it is new enough (6.6 or later), the modules (loaded, built in, loadable or missing) and which function works here, and what it lacks where it does not. Runs without the daemon, also before setting up; exit code 1 if wanderlan cannot run on this kernel'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "tune" -d 'Measure with a peer whether spreading the receive work over the cores (RPS) helps, on both boxes, and keep the better setting (about 30 s of full load; done by itself whenever a tunnel comes up)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "speedtest" -d 'Measure the throughput to a peer: TCP between the boxes over the transport network, and frames through the tunnel, both ways. Towards a client behind NAT, start it on the client'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "invite" -d 'Invite a new site: prints the command to run there'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "online" -d 'Take a site online: its tunnels come up (sites that joined with an invitation start offline)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "offline" -d 'Take a site offline: its tunnels go down until it is online again'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "manage" -d 'Set who changes the tunnel of a client to its server: its VLANs, mappings, the VLANs of that tunnel, breakouts, port forwards and online state. "server": only its server, "client": only the client, "both". Its address, its server and removing it stay with its server'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "rename" -d 'Rename a site: this site always, a client of this site too. Everything that names it follows, on every site'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "role" -d 'Make a site a server (connected with the other servers) or a client of another site (its only tunnel leads there)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "own-vlans" -d 'Set the own VLANs of a site: on its trunk and towards its own clients only, never towards its server. A site may always set its own'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "breakout" -d 'The local internet breakout of VLANs of a client: their public IPv4 and IPv6 destinations leave through that site\'s own uplink (masqueraded) instead of the tunnel to its server; private destinations and the exceptions still go through the tunnel. "off": all through the tunnel again. A server breaks out nothing (the gateways are there). Without arguments: the breakouts of this site'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "tunnel-vlans" -d 'Limit the VLANs of the tunnel between two sites (on top of the VLANs both take part in), or lift the limit ("all"). "none": the tunnel carries no VLAN'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "encrypt" -d 'Let a tunnel run through WireGuard ("on") or in the clear ("off")'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "site" -d 'Sites by hand: add one, remove one, or set its VLANs. A new site usually joins with an invitation instead (`wanderlan invite`)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "vlans" -d 'Set the VLANs of the network: every site takes part in them unless it has VLANs of its own (`wanderlan site vlans`)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "map" -d 'VLAN mappings: a VLAN of the network (the source VLAN) has another ID on the trunk of one site (the mapped VLAN), or is untagged there ("native")'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "settings" -d 'The settings of this site: shown, or one of them changed. They change this site only; every site sets its own'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "trunk" -d 'The trunk ports: of the tunnel to a site (a segment of its own on this site; "default": the default trunk again), or with this site\'s own name the ports of the default trunk. Several ports separated by commas are bridged like the ports of a switch'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "new" -d 'Start a new network with this site as its first site, like the setup in `wanderlan`; other sites join with `wanderlan invite`'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "join" -d 'Join an existing network with an invitation'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "reset" -d 'Remove everything wanderlan set up on this site: bridge, tunnels, rules, configuration and invitations. The site is unconfigured again'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "networks" -d 'The networks of this box: one box can take part in several networks, each with its own sites, identity and ports'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "upnp" -d 'The ports the devices opened at the breakouts of this site (UPnP, NAT-PMP), and closing them'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "forward" -d 'Port forwards of clients: a port of the uplink of a client leads to a device of one of its VLANs, as a router at home does it (also without a local breakout). Only clients forward ports; a server has the gateways. Without arguments: the forwards of the network'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "interface" -d 'Addresses of this box itself in VLANs of the network: an interface per VLAN, reached through the tunnels and from the trunk like any device there (SSH and ping, unless set otherwise). Only its own subnet, until --routes or --default-route name more. Without arguments: the interfaces of this box'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "history" -d 'The changes of the network this site kept (its last 100 revisions): when each was confirmed here, how it came (made here and by whom, via a peer, a join, the files), which sites signed it and how many lines it changed. With a revision: what it changed'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "revert" -d 'Take back the change that made a revision; the changes after it stay (refused where one of them changed the same part again, or where this site did not keep the revision before it). With --to: the whole network as it was at a revision (later changes and the sites added since go, sites removed since come back). Applied like every change: who may change what and the signatures count'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "backup" -d 'Back up this box (as root): the identity, the confirmed configuration, the signatures and the invitations of every network it is part of, in a file encrypted with a passphrase (asked twice, or the first line of --passphrase-file). `wanderlan restore` puts it back'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "restore" -d 'Put a backup back (as root): on a new box, or on this one after `wanderlan reset`. Its networks must not be configured here; they come back with the same identity and configuration, as after a restart'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "support" -d 'Write a support bundle: an archive with the status, the check, the log and the configuration of every network, the kernel, the interfaces, routes and rules of this box and the journal of the daemon; no keys. As root it holds more (the journal, nftables)'
complete -c wanderlan -n "__fish_wanderlan_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand status" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand status" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand status" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand status" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand check" -l timeout -d 'How long to wait for the daemon\'s answer' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand check" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand check" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand check" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand check" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand validate" -l local -d 'A local.toml to check together with the network' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand validate" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand validate" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand validate" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand validate" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l network -d 'network.toml to apply' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l local -d 'local.toml to apply (default: the running one)' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand apply" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand confirm" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand confirm" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand confirm" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rollback" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rollback" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rollback" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand init" -l dir -d 'Directory to write the files to; prints them if omitted' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand init" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand init" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand init" -l force -d 'Overwrite existing files'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand init" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand export" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand export" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand export" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlan" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlan" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlan" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlan" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand macs" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand macs" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand macs" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand macs" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand unblock" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand unblock" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand unblock" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand log" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand log" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand log" -s f -l follow -d 'Keep printing new events'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand log" -l json -d 'Print each event as a JSON object on a line of its own'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand log" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand probe" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand probe" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand probe" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand perf" -l seconds -d 'How long to watch (at most 30 s)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand perf" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand perf" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand perf" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand perf" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand kernel" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand kernel" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand kernel" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand kernel" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tune" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tune" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tune" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tune" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand speedtest" -l seconds -d 'Seconds per measurement (at most 10)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand speedtest" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand speedtest" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand speedtest" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand speedtest" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l name -d 'Name of the new site (default: its host name). The name of an existing site lets a box at its address take that site over once its box no longer answers (it was reset), with its rules and its role: then without other rules' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l vlans -d 'VLANs of the new site, e.g. native,10-50 (default: the network\'s)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l native -d 'Source VLAN for the untagged traffic of the new site' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l map -d 'Mapping SOURCE:MAPPED, e.g. 30:130: source VLAN 30 is VLAN 130 on the new site\'s trunk (repeatable)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l changes -d 'Who changes the tunnel of the new site later (its VLANs, mappings, breakouts, port forwards, online state): "server" (only this site, the default), "client" (only the new site) or "both"' -r -f -a "server\t''
client\t''
both\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l valid -d 'How long the invitation is valid, e.g. 2h or 7d, or "never" (until it is used or deleted). Default: 24h' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -l plain -d 'The tunnel of the new site runs in the clear, not through WireGuard (in a LAN, for full speed); `wanderlan encrypt` switches it later'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -f -a "list" -d 'List the open invitations of this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -f -a "delete" -d 'Delete an open invitation'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and not __fish_seen_subcommand_from list delete help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from list" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from list" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from list" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from delete" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from delete" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from help" -f -a "list" -d 'List the open invitations of this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete an open invitation'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand invite; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand online" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand online" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand online" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand online" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand online" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand online" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand offline" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand offline" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand offline" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand offline" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand offline" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand offline" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand manage" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand manage" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand manage" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand manage" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand manage" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand manage" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rename" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rename" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rename" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rename" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rename" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand rename" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -l plain -d 'Its new tunnels run in the clear, not through WireGuard'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand role" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand own-vlans" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand own-vlans" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand own-vlans" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand own-vlans" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand own-vlans" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand own-vlans" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l uplink -d 'The interface of that site the VLANs leave by; "auto": the one of its default route' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l except -d 'Destinations that still go through the tunnel, e.g. 203.0.113.0/24,2001:db8::/32; "none": no exceptions' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l upnp -d 'Whether the devices of the VLANs may open ports on the uplink themselves, so the internet reaches them there (UPnP and NAT-PMP, answered by the box; IPv4): "on" or "off"' -r -f -a "on\t''
off\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l natpmp -d 'With UPnP: NAT-PMP too ("on") or UPnP alone ("off", as --upnp on leaves it where UPnP was off; NAT-PMP takes the sender address on trust, UDP: one device can open a port to another)' -r -f -a "on\t''
off\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check -d 'The breakout check: every new connection of the breakout passes at once, a test packet of the same device to the same destination goes through the tunnel and the firewall of the server site, and what that firewall refuses is cut. Where the test ends: "firewall" (TTL 1, at the gateway; only for pfSense and OPNsense, whose rules come before the TTL), "behind" (TTL 2, at the router behind it; any firewall), "destination" (a real attempt, the destination sees it) or "off" (the default)' -r -f -a "firewall\t''
behind\t''
destination\t''
off\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check-mode -d 'What a new connection does until the firewall has answered: "fast" (it passes at once and is cut shortly after when the firewall refuses it; while the server does not answer, everything passes untested; the default) or "strict" (its first packet waits in the box, one round through the tunnel; without a verdict nothing leaves, and while the server does not answer the breakout is closed for new connections). "strict" needs --check-gateway and goes neither with --upnp on nor with --check-silent allow' -r -f -a "fast\t''
strict\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check-silent -d 'What a test without an answer means: "block" (refused, as a Block rule drops silently; the default) or "allow" (only an answer that refuses cuts)' -r -f -a "block\t''
allow\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check-remember -d 'How long a verdict holds for new connections of the same device to the same destination and port, 1 to 86400 seconds (default 60)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check-outage -d 'With --check-mode strict: how long after its last test a target the firewall let through still works while the server does not answer, 0 to 86400 seconds (0: nothing new leaves any more as soon as it is away), or "default" (as long as --check-remember). It works only as long as the device still knows the address of its gateway, in the lab about 12 seconds after the outage began: nobody tells it that address while the server is away. As soon as the server answers again only --check-remember counts' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check-wait -d 'How long a test waits for an answer, 100 to 10000 milliseconds (default 1000)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l check-gateway -d 'The gateways of the VLAN at the server site whose firewall decides, with commas: addresses in the VLAN or MAC addresses, e.g. 10.20.0.1 or, for a pair of firewalls, the shared address and those of both. The tests go to the first one, and only they answer. "none": the gateway each device uses (the default)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l forget -d 'The breakout checks of these VLANs of this site forget their verdicts now, e.g. 20,30 or "all": after a change at the firewall, the next connection of every device is tested anew' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l cut -d 'With --forget: end the connections that run through these breakouts too (the devices open them again, then tested)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l json -d 'Print the breakouts of this site as JSON (without arguments)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand breakout" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tunnel-vlans" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tunnel-vlans" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tunnel-vlans" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tunnel-vlans" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tunnel-vlans" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand tunnel-vlans" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -l all -d 'Every tunnel this site may change'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand encrypt" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -f -a "add" -d 'Add a site by hand: online right away and managed by this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -f -a "remove" -d 'Remove a site with its VLAN mappings and the limits and encryption of its tunnels (with its clients only with --with-clients)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -f -a "vlans" -d 'Set the VLANs of a site; "default": those of the network'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -f -a "address" -d 'Set the address a site is reached at in the transport network (its server decides; a server: every server)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and not __fish_seen_subcommand_from add remove vlans address help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l server -d 'The site it is a client of (its only tunnel leads there); "none": a server. Default: this site' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l vlans -d 'Its VLANs, e.g. 10,20; default: those of the network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l plain -d 'Its tunnel runs in the clear, not through WireGuard (a server: its tunnels to the other servers)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -l with-clients -d 'Remove its clients (and theirs) with it: a server that is gone for good; they join again as new sites'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from remove" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from vlans" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from vlans" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from vlans" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from vlans" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from vlans" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from vlans" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from address" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from address" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from address" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from address" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from address" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from address" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a site by hand: online right away and managed by this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from help" -f -a "remove" -d 'Remove a site with its VLAN mappings and the limits and encryption of its tunnels (with its clients only with --with-clients)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from help" -f -a "vlans" -d 'Set the VLANs of a site; "default": those of the network'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from help" -f -a "address" -d 'Set the address a site is reached at in the transport network (its server decides; a server: every server)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand site; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlans" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlans" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlans" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlans" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlans" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand vlans" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and not __fish_seen_subcommand_from add del help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and not __fish_seen_subcommand_from add del help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and not __fish_seen_subcommand_from add del help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and not __fish_seen_subcommand_from add del help" -f -a "add" -d 'Add a mapping, or change the mapped VLAN of a source VLAN'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and not __fish_seen_subcommand_from add del help" -f -a "del" -d 'Delete the mapping of a source VLAN at a site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and not __fish_seen_subcommand_from add del help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from add" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from add" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from add" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from add" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from add" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from del" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from del" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from del" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from del" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from del" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from del" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a mapping, or change the mapped VLAN of a source VLAN'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from help" -f -a "del" -d 'Delete the mapping of a source VLAN at a site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand map; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -l json -d 'Print all settings as JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand settings" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand trunk" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand trunk" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand trunk" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand trunk" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand trunk" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand trunk" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l name -d 'Name of this site (default: the host name)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l address -d 'Its address in the transport network, IPv4 or IPv6 (default: that of a VPN interface, else another one, the one of the default route last)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l trunk -d 'Interface carrying the VLANs (default: the only interface that carries neither the transport network nor the default route)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l vlans -d 'VLANs of the network, e.g. native,10-50 (default: all of them and the untagged traffic)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand new" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand join" -l name -d 'Name of this site (default: the host name)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand join" -l trunk -d 'Interface carrying the VLANs (default: the only interface that leads neither to the inviting site nor to the default route)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand join" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand join" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand join" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand reset" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand reset" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand reset" -l yes -d 'Do not ask for confirmation'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand reset" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -f -a "list" -d 'List the networks (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -f -a "add" -d 'Add a network, unconfigured: then `wanderlan --net <name>` (the setup wizard starts it) or `wanderlan --net <name> join ...`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -f -a "remove" -d 'Reset a network on this box and remove it'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and not __fish_seen_subcommand_from list add remove help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from list" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from list" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from list" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from add" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from add" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from remove" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from remove" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from remove" -l yes -d 'Do not ask for confirmation'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from remove" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from help" -f -a "list" -d 'List the networks (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a network, unconfigured: then `wanderlan --net <name>` (the setup wizard starts it) or `wanderlan --net <name> join ...`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from help" -f -a "remove" -d 'Reset a network on this box and remove it'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand networks; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and not __fish_seen_subcommand_from list close help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and not __fish_seen_subcommand_from list close help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and not __fish_seen_subcommand_from list close help" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and not __fish_seen_subcommand_from list close help" -f -a "list" -d 'List the ports, their devices and whether those are there (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and not __fish_seen_subcommand_from list close help" -f -a "close" -d 'Close a port (`wanderlan upnp close 44 tcp 18080`) or every port of a device (`wanderlan upnp close 44 10.44.0.3`). A device that still wants one asks for it again; for good: `--upnp off`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and not __fish_seen_subcommand_from list close help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from list" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from list" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from list" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from close" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from close" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from close" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from help" -f -a "list" -d 'List the ports, their devices and whether those are there (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from help" -f -a "close" -d 'Close a port (`wanderlan upnp close 44 tcp 18080`) or every port of a device (`wanderlan upnp close 44 10.44.0.3`). A device that still wants one asks for it again; for good: `--upnp off`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand upnp; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -f -a "list" -d 'List the forwards of the network, with how those of this site are (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -f -a "add" -d 'Forward a port (or a range) of the uplink of a client to a device of one of its VLANs, e.g. `wanderlan forward add office 20 tcp 443 10.20.0.5`, `wanderlan forward add office 20 both 27015-27030 10.20.0.7 --name games`, `wanderlan forward add office 20 tcp 2222 10.20.0.9:22 --from 198.51.100.0/24`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -f -a "remove" -d 'Remove a forward: its number in the list, or its name'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -f -a "on" -d 'Switch a forward on again'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -f -a "off" -d 'Switch a forward off (it stays in the list)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and not __fish_seen_subcommand_from list add remove on off help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from list" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from list" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from list" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l name -d 'What it is called (to switch or remove it by name)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l from -d 'Only from these senders, e.g. 198.51.100.0/24,203.0.113.7; "any" (the default): from anyone' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l uplink -d 'The interface of the client it comes in at; "auto" (the default): the uplink of the VLAN (that of its breakout, else the one of the default route)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l reflection -d 'NAT reflection: the devices of the VLAN reach it by the public address too ("on", the default) or not ("off")' -r -f -a "on\t''
off\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l off -d 'Add it switched off'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from remove" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from remove" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from remove" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from remove" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from remove" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from remove" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from on" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from on" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from on" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from on" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from on" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from on" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from off" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from off" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from off" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from off" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from off" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from off" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from help" -f -a "list" -d 'List the forwards of the network, with how those of this site are (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from help" -f -a "add" -d 'Forward a port (or a range) of the uplink of a client to a device of one of its VLANs, e.g. `wanderlan forward add office 20 tcp 443 10.20.0.5`, `wanderlan forward add office 20 both 27015-27030 10.20.0.7 --name games`, `wanderlan forward add office 20 tcp 2222 10.20.0.9:22 --from 198.51.100.0/24`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from help" -f -a "remove" -d 'Remove a forward: its number in the list, or its name'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from help" -f -a "on" -d 'Switch a forward on again'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from help" -f -a "off" -d 'Switch a forward off (it stays in the list)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand forward; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -f -a "list" -d 'List the interfaces with their addresses and how they are (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -f -a "add" -d 'Give this box an address in a VLAN, e.g. `wanderlan interface add 10` (DHCP), `wanderlan interface add 20 --ipv4 192.0.2.57/24`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -f -a "set" -d 'Change an interface; what is not given stays as it is. E.g. `wanderlan interface set 10 --allow ssh,ping,https`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -f -a "renew" -d 'Ask the DHCP server or the router of the VLAN for an address now'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -f -a "remove" -d 'Remove an interface with its address'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and not __fish_seen_subcommand_from list add set renew remove help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from list" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from list" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from list" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l tunnel -d 'The site whose tunnel has a trunk of its own: the VLAN of that trunk' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l mac -d 'Its MAC address: "derived" (the default: computed from this box, the network and the VLAN, the same after a reinstallation), "random" (drawn once and kept) or an address of your own' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l ipv4 -d '"dhcp" (the default), an address with its prefix such as 192.0.2.57/24, or "off"' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l gateway -d 'The gateway of the VLAN, "auto": the one DHCP names. Used only for --routes and --default-route' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l ipv6 -d '"off" (the default), "slaac" (from the router of the VLAN), or an address with its prefix' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l gateway6 -d 'As --gateway, "auto": the router that advertises itself' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l routes -d 'Networks behind the gateway that this box reaches through it and that reach this box, e.g. 198.51.100.0/24; "none" (the default): only the subnet of the VLAN' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l default-route -d 'New connections of this box to everywhere else leave through the gateway too ("on") or by the uplink as before ("off", the default). The tunnels always stay on the uplink' -r -f -a "on\t''
off\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l dns -d 'DNS servers for --dns-domains; "none": those of DHCP' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l dns-domains -d 'The domains these DNS servers are asked for (needs systemd-resolved); "none" (the default): they are only shown' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l allow -d 'What the VLAN reaches on this box: ssh, ping, http, https, snmp, or ports such as tcp/8443 or udp/5000-5010; "none": nothing. Default: ssh,ping' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l allow-from -d 'Only from these addresses or networks; "none" (the default): from everyone this box answers' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l tunnel -d 'The site whose tunnel has a trunk of its own' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l mac -d 'Its MAC address: "derived" (the default: computed from this box, the network and the VLAN, the same after a reinstallation), "random" (drawn once and kept) or an address of your own' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l ipv4 -d '"dhcp" (the default), an address with its prefix such as 192.0.2.57/24, or "off"' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l gateway -d 'The gateway of the VLAN, "auto": the one DHCP names. Used only for --routes and --default-route' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l ipv6 -d '"off" (the default), "slaac" (from the router of the VLAN), or an address with its prefix' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l gateway6 -d 'As --gateway, "auto": the router that advertises itself' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l routes -d 'Networks behind the gateway that this box reaches through it and that reach this box, e.g. 198.51.100.0/24; "none" (the default): only the subnet of the VLAN' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l default-route -d 'New connections of this box to everywhere else leave through the gateway too ("on") or by the uplink as before ("off", the default). The tunnels always stay on the uplink' -r -f -a "on\t''
off\t''"
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l dns -d 'DNS servers for --dns-domains; "none": those of DHCP' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l dns-domains -d 'The domains these DNS servers are asked for (needs systemd-resolved); "none" (the default): they are only shown' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l allow -d 'What the VLAN reaches on this box: ssh, ping, http, https, snmp, or ports such as tcp/8443 or udp/5000-5010; "none": nothing. Default: ssh,ping' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l allow-from -d 'Only from these addresses or networks; "none" (the default): from everyone this box answers' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from set" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from renew" -l tunnel -d 'The site whose tunnel has a trunk of its own' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from renew" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from renew" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from renew" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -l tunnel -d 'The site whose tunnel has a trunk of its own' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from remove" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from help" -f -a "list" -d 'List the interfaces with their addresses and how they are (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from help" -f -a "add" -d 'Give this box an address in a VLAN, e.g. `wanderlan interface add 10` (DHCP), `wanderlan interface add 20 --ipv4 192.0.2.57/24`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from help" -f -a "set" -d 'Change an interface; what is not given stays as it is. E.g. `wanderlan interface set 10 --allow ssh,ping,https`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from help" -f -a "renew" -d 'Ask the DHCP server or the router of the VLAN for an address now'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from help" -f -a "remove" -d 'Remove an interface with its address'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand interface; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand history" -s n -l count -d 'Show the newest so many' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand history" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand history" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand history" -l json -d 'Print JSON'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand history" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -l to -d 'Put the whole network back as it was at this revision' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -l timeout -d 'Time to confirm, e.g. 60s (default: the commit timeout)' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -l confirm -d 'Confirm the change right away'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -l dry-run -d 'Only show what would change (the diff and what the check finds); nothing is applied'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand revert" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand backup" -s o -l output -d 'The file to write (default: wanderlan-<site>-<date>.backup here)' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand backup" -l passphrase-file -d 'Read the passphrase from the first line of this file' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand backup" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand backup" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand backup" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand restore" -l trunk -d 'The trunk of this box instead of the one in the backup (other hardware): INTERFACE where the backup holds one network, else NETWORK=INTERFACE for each network that takes another one (repeatable); trunks of single tunnels with ports this box does not have are dropped' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand restore" -l passphrase-file -d 'Read the passphrase from the first line of this file' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand restore" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand restore" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand restore" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand support" -s o -l output -d 'The file to write (default: wanderlan-support-<site>-<date>.tar.gz here)' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand support" -l socket -d 'Socket of the daemon' -r -F
complete -c wanderlan -n "__fish_wanderlan_using_subcommand support" -l net -d 'The network of this box to work on (`wanderlan networks` lists them); without it the default network' -r
complete -c wanderlan -n "__fish_wanderlan_using_subcommand support" -s h -l help -d 'Print help'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "status" -d 'Show the state of this site and its peers'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "check" -d 'Check this site for monitoring (Nagios, Icinga, a systemd timer): a line OK, WARNING or CRITICAL with what is wrong, then a line per problem. Exit code 0 (OK), 1 (WARNING), 2 (CRITICAL: also a daemon that does not run or answer), 3 (UNKNOWN: no permission, no such network, wrong arguments)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "validate" -d 'Check a network.toml (and optionally a local.toml) for errors'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "apply" -d 'Apply a configuration; it is rolled back unless confirmed in time'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "confirm" -d 'Make the pending change permanent'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "rollback" -d 'Revert the pending change now'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "init" -d 'Write an example network.toml and local.toml'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "export" -d 'Print the running network.toml (on a client: its part of the network)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "vlan" -d 'Show the live traffic of one VLAN on every port of this site and the MAC addresses in it'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "macs" -d 'Show the learned MAC addresses with the IP addresses, names and vendors of the devices, grouped by VLAN'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "unblock" -d 'Re-enable a port shut down by the loop guard (a confirmed change does that too)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "log" -d 'Show the event log'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "probe" -d 'Measure the path MTU to all peers now'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "perf" -d 'Look at what limits the throughput of this box: the load of the cores (with WireGuard\'s workers), the receive and send queues, packet sockets that copy every sent packet, the path MTU, connection tracking. Best during a transfer between devices behind the trunks'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "kernel" -d 'Check what this kernel has for wanderlan: whether it is new enough (6.6 or later), the modules (loaded, built in, loadable or missing) and which function works here, and what it lacks where it does not. Runs without the daemon, also before setting up; exit code 1 if wanderlan cannot run on this kernel'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "tune" -d 'Measure with a peer whether spreading the receive work over the cores (RPS) helps, on both boxes, and keep the better setting (about 30 s of full load; done by itself whenever a tunnel comes up)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "speedtest" -d 'Measure the throughput to a peer: TCP between the boxes over the transport network, and frames through the tunnel, both ways. Towards a client behind NAT, start it on the client'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "invite" -d 'Invite a new site: prints the command to run there'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "online" -d 'Take a site online: its tunnels come up (sites that joined with an invitation start offline)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "offline" -d 'Take a site offline: its tunnels go down until it is online again'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "manage" -d 'Set who changes the tunnel of a client to its server: its VLANs, mappings, the VLANs of that tunnel, breakouts, port forwards and online state. "server": only its server, "client": only the client, "both". Its address, its server and removing it stay with its server'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "rename" -d 'Rename a site: this site always, a client of this site too. Everything that names it follows, on every site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "role" -d 'Make a site a server (connected with the other servers) or a client of another site (its only tunnel leads there)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "own-vlans" -d 'Set the own VLANs of a site: on its trunk and towards its own clients only, never towards its server. A site may always set its own'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "breakout" -d 'The local internet breakout of VLANs of a client: their public IPv4 and IPv6 destinations leave through that site\'s own uplink (masqueraded) instead of the tunnel to its server; private destinations and the exceptions still go through the tunnel. "off": all through the tunnel again. A server breaks out nothing (the gateways are there). Without arguments: the breakouts of this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "tunnel-vlans" -d 'Limit the VLANs of the tunnel between two sites (on top of the VLANs both take part in), or lift the limit ("all"). "none": the tunnel carries no VLAN'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "encrypt" -d 'Let a tunnel run through WireGuard ("on") or in the clear ("off")'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "site" -d 'Sites by hand: add one, remove one, or set its VLANs. A new site usually joins with an invitation instead (`wanderlan invite`)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "vlans" -d 'Set the VLANs of the network: every site takes part in them unless it has VLANs of its own (`wanderlan site vlans`)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "map" -d 'VLAN mappings: a VLAN of the network (the source VLAN) has another ID on the trunk of one site (the mapped VLAN), or is untagged there ("native")'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "settings" -d 'The settings of this site: shown, or one of them changed. They change this site only; every site sets its own'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "trunk" -d 'The trunk ports: of the tunnel to a site (a segment of its own on this site; "default": the default trunk again), or with this site\'s own name the ports of the default trunk. Several ports separated by commas are bridged like the ports of a switch'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "new" -d 'Start a new network with this site as its first site, like the setup in `wanderlan`; other sites join with `wanderlan invite`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "join" -d 'Join an existing network with an invitation'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "reset" -d 'Remove everything wanderlan set up on this site: bridge, tunnels, rules, configuration and invitations. The site is unconfigured again'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "networks" -d 'The networks of this box: one box can take part in several networks, each with its own sites, identity and ports'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "upnp" -d 'The ports the devices opened at the breakouts of this site (UPnP, NAT-PMP), and closing them'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "forward" -d 'Port forwards of clients: a port of the uplink of a client leads to a device of one of its VLANs, as a router at home does it (also without a local breakout). Only clients forward ports; a server has the gateways. Without arguments: the forwards of the network'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "interface" -d 'Addresses of this box itself in VLANs of the network: an interface per VLAN, reached through the tunnels and from the trunk like any device there (SSH and ping, unless set otherwise). Only its own subnet, until --routes or --default-route name more. Without arguments: the interfaces of this box'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "history" -d 'The changes of the network this site kept (its last 100 revisions): when each was confirmed here, how it came (made here and by whom, via a peer, a join, the files), which sites signed it and how many lines it changed. With a revision: what it changed'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "revert" -d 'Take back the change that made a revision; the changes after it stay (refused where one of them changed the same part again, or where this site did not keep the revision before it). With --to: the whole network as it was at a revision (later changes and the sites added since go, sites removed since come back). Applied like every change: who may change what and the signatures count'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "backup" -d 'Back up this box (as root): the identity, the confirmed configuration, the signatures and the invitations of every network it is part of, in a file encrypted with a passphrase (asked twice, or the first line of --passphrase-file). `wanderlan restore` puts it back'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "restore" -d 'Put a backup back (as root): on a new box, or on this one after `wanderlan reset`. Its networks must not be configured here; they come back with the same identity and configuration, as after a restart'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "support" -d 'Write a support bundle: an archive with the status, the check, the log and the configuration of every network, the kernel, the interfaces, routes and rules of this box and the journal of the daemon; no keys. As root it holds more (the journal, nftables)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and not __fish_seen_subcommand_from status check validate apply confirm rollback init export vlan macs unblock log probe perf kernel tune speedtest invite online offline manage rename role own-vlans breakout tunnel-vlans encrypt site vlans map settings trunk new join reset networks upnp forward interface history revert backup restore support help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from invite" -f -a "list" -d 'List the open invitations of this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from invite" -f -a "delete" -d 'Delete an open invitation'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from site" -f -a "add" -d 'Add a site by hand: online right away and managed by this site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from site" -f -a "remove" -d 'Remove a site with its VLAN mappings and the limits and encryption of its tunnels (with its clients only with --with-clients)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from site" -f -a "vlans" -d 'Set the VLANs of a site; "default": those of the network'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from site" -f -a "address" -d 'Set the address a site is reached at in the transport network (its server decides; a server: every server)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from map" -f -a "add" -d 'Add a mapping, or change the mapped VLAN of a source VLAN'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from map" -f -a "del" -d 'Delete the mapping of a source VLAN at a site'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from networks" -f -a "list" -d 'List the networks (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from networks" -f -a "add" -d 'Add a network, unconfigured: then `wanderlan --net <name>` (the setup wizard starts it) or `wanderlan --net <name> join ...`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from networks" -f -a "remove" -d 'Reset a network on this box and remove it'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from upnp" -f -a "list" -d 'List the ports, their devices and whether those are there (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from upnp" -f -a "close" -d 'Close a port (`wanderlan upnp close 44 tcp 18080`) or every port of a device (`wanderlan upnp close 44 10.44.0.3`). A device that still wants one asks for it again; for good: `--upnp off`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from forward" -f -a "list" -d 'List the forwards of the network, with how those of this site are (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from forward" -f -a "add" -d 'Forward a port (or a range) of the uplink of a client to a device of one of its VLANs, e.g. `wanderlan forward add office 20 tcp 443 10.20.0.5`, `wanderlan forward add office 20 both 27015-27030 10.20.0.7 --name games`, `wanderlan forward add office 20 tcp 2222 10.20.0.9:22 --from 198.51.100.0/24`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from forward" -f -a "remove" -d 'Remove a forward: its number in the list, or its name'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from forward" -f -a "on" -d 'Switch a forward on again'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from forward" -f -a "off" -d 'Switch a forward off (it stays in the list)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from interface" -f -a "list" -d 'List the interfaces with their addresses and how they are (the default)'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from interface" -f -a "add" -d 'Give this box an address in a VLAN, e.g. `wanderlan interface add 10` (DHCP), `wanderlan interface add 20 --ipv4 192.0.2.57/24`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from interface" -f -a "set" -d 'Change an interface; what is not given stays as it is. E.g. `wanderlan interface set 10 --allow ssh,ping,https`'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from interface" -f -a "renew" -d 'Ask the DHCP server or the router of the VLAN for an address now'
complete -c wanderlan -n "__fish_wanderlan_using_subcommand help; and __fish_seen_subcommand_from interface" -f -a "remove" -d 'Remove an interface with its address'
