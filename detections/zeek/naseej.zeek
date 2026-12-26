##! Naseej behaviour detections. Each looks at how a host behaves, not at what a payload contains.
@load base/frameworks/notice
@load base/protocols/smb

module Naseej;

export {
	redef enum Notice::Type += { Beaconing, DNS_Tunnel, Admin_Share };

	## Beaconing: this many check-ins in a row with nearly equal gaps.
	const beacon_checkins = 10 &redef;
	## Largest allowed spread of the gaps (standard deviation divided by mean).
	const beacon_spread = 0.3 &redef;
	## Gaps shorter than this are page loads and scripts, not check-ins.
	const beacon_min_gap = 1.0 &redef;
	## DNS tunnelling: this many different long names under one domain within five minutes.
	const tunnel_names = 20 &redef;
	const tunnel_label_length = 40 &redef;
	## Hosts that are allowed to open administrative shares.
	const share_admins: set[addr] = { } &redef;
}

type Rhythm: record {
	last: time;
	gaps: vector of double;
};

global rhythm: table[addr, addr, port] of Rhythm &create_expire = 1 day;

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	local key_o = c$id$orig_h;
	local key_r = c$id$resp_h;
	local p = c$id$resp_p;
	if ( [key_o, key_r, p] !in rhythm )
		{
		rhythm[key_o, key_r, p] = Rhythm($last = network_time(), $gaps = vector());
		return;
		}
	local r = rhythm[key_o, key_r, p];
	local gap = interval_to_double(network_time() - r$last);
	r$last = network_time();
	if ( gap < beacon_min_gap )
		{
		r$gaps = vector();
		return;
		}
	r$gaps += gap;
	if ( |r$gaps| < beacon_checkins )
		return;
	local sum = 0.0;
	for ( _, g in r$gaps )
		sum += g;
	local mean = sum / |r$gaps|;
	local sq = 0.0;
	for ( _, g2 in r$gaps )
		sq += ( g2 - mean ) * ( g2 - mean );
	local spread = sqrt(sq / |r$gaps|) / mean;
	r$gaps = vector();
	if ( spread <= beacon_spread )
		NOTICE([$note = Beaconing, $conn = c, $identifier = cat(key_o, key_r, p), $suppress_for = 1 hr,
		        $msg = fmt("%s contacted %s:%s %d times, every %.1f seconds", key_o, key_r, p, beacon_checkins, mean),
		        $sub = fmt("spread %.2f", spread)]);
	}

# Not SumStats: in a cluster, as on Security Onion, it looks at a fast burst once and then not again for a minute, so a
# short tunnel was reported minutes late or not at all. Each worker counts for itself instead.
global long_names: table[addr, addr, string] of set[string] &create_expire = 5 min;

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	local parts = split_string(query, /\./);
	if ( |parts| < 3 || |parts[0]| < tunnel_label_length )
		return;
	local host = c$id$orig_h;
	local server = c$id$resp_h;  # part of the key, so that nobody can hide behind the domain of one of our own tests
	local parent = fmt("%s.%s", parts[|parts| - 2], parts[|parts| - 1]);
	if ( [host, server, parent] !in long_names )
		long_names[host, server, parent] = set();
	local names = long_names[host, server, parent];
	if ( |names| >= tunnel_names || query in names )
		return;
	add names[query];
	if ( |names| == tunnel_names )
		NOTICE([$note = DNS_Tunnel, $src = host, $identifier = cat(host, server, parent),
		        $msg = fmt("%s looked up %d different long names under %s", host, tunnel_names, parent)]);
	}

event smb2_tree_connect_request(c: connection, hdr: SMB2::Header, path: string)
	{
	if ( /\\(ADMIN|C)\$$/i in path && Site::is_local_addr(c$id$orig_h) && c$id$orig_h !in share_admins )
		NOTICE([$note = Admin_Share, $conn = c, $identifier = cat(c$id$orig_h, c$id$resp_h),
		        $msg = fmt("%s opened the administrative share %s", c$id$orig_h, path)]);
	}
