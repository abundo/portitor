// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package datastore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/abundo/portitor/internal/schema"
)

// Migrations bring the RFC 7951 JSON of a whole tree of an earlier release
// to this one's shape, by the module's name (the schema root's): each one
// takes the top-level object and reports whether it changed it. They run
// wherever a whole tree is read (UnmarshalJSON): the candidate, the kept
// commits, copies, backups, bundles. Each must leave a tree of this
// release's shape alone, so reading one twice is reading it once.
var migrations = map[string][]func(obj map[string]json.RawMessage) (bool, error){
	"portitor":        {hostToRoot, haToCluster, dropVFFirewall, routingGroups},
	"portitor-portal": {portalHAToCluster},
}

// Migrate is data, a whole tree's JSON of the schema root's module, in
// this release's shape, and whether a migration changed it: the module's
// migrations, then the moves its schema declares (px:moved-from).
func Migrate(root *schema.Node, data []byte) ([]byte, bool, error) {
	ms := slices.Clone(migrations[root.Name])
	ms = append(ms, func(obj map[string]json.RawMessage) (bool, error) {
		return moveObject(root, obj, root.Name+":")
	})
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return data, false, nil // readObject says what is wrong with it
	}
	changed := false
	for _, m := range ms {
		c, err := m(obj)
		if err != nil {
			return nil, false, err
		}
		changed = changed || c
	}
	if !changed {
		return data, false, nil
	}
	out, err := json.Marshal(obj)
	return out, true, err
}

// moveObject moves the members of obj, an object of the node s (an entry
// or the root, whose names have the prefix pfx), that px:moved-from says
// are below it in containers now, and does so below its members.
func moveObject(s *schema.Node, obj map[string]json.RawMessage, pfx string) (bool, error) {
	changed := false
	names := slices.Sorted(maps.Keys(obj))
	for _, k := range names {
		local := strings.TrimPrefix(k, pfx)
		if strings.Contains(local, ":") {
			continue // another module's
		}
		v := obj[k]
		c := s.Child(local)
		// A list of before named as a container now (the firewalls'
		// list, firewall, is system firewall; firewall is the rules').
		if c != nil && c.Kind == schema.Container && len(bytes.TrimSpace(v)) > 0 && bytes.TrimSpace(v)[0] == '[' {
			c = nil
		}
		if c != nil {
			continue
		}
		if r := s.Renamed(local); r != nil {
			// A node renamed in place (px:was).
			delete(obj, k)
			if _, have := obj[pfx+r.Name]; !have {
				obj[pfx+r.Name] = v
			}
			changed = true
			continue
		}
		t := s.Moved(local)
		if t == nil {
			continue
		}
		var chain []*schema.Node // the containers from s to t
		for x := t.Parent; x != s; x = x.Parent {
			chain = append(chain, x)
		}
		slices.Reverse(chain)
		delete(obj, k)
		if err := placeAt(obj, chain, t.Name, v, pfx); err != nil {
			return false, err
		}
		changed = true
	}
	// Below its members: the lists' entries and the containers.
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		c := s.Child(strings.TrimPrefix(k, pfx))
		if c == nil || !c.IsDir() {
			continue
		}
		out, ch, err := moveBelow(c, obj[k])
		if err != nil {
			return false, err
		}
		if ch {
			obj[k], changed = out, true
		}
	}
	return changed, nil
}

// moveBelow is moveObject on v, the JSON of the list or container c.
func moveBelow(c *schema.Node, v json.RawMessage) (json.RawMessage, bool, error) {
	one := func(raw json.RawMessage) (json.RawMessage, bool, error) {
		var o map[string]json.RawMessage
		if json.Unmarshal(raw, &o) != nil || o == nil {
			return raw, false, nil // readObject says what is wrong with it
		}
		ch, err := moveObject(c, o, "")
		if err != nil || !ch {
			return raw, false, err
		}
		out, err := json.Marshal(o)
		return out, err == nil, err
	}
	if c.Kind == schema.Container {
		return one(v)
	}
	var es []json.RawMessage
	if json.Unmarshal(v, &es) != nil {
		return v, false, nil
	}
	changed := false
	for i, e := range es {
		out, ch, err := one(e)
		if err != nil {
			return nil, false, err
		}
		if ch {
			es[i], changed = out, true
		}
	}
	if !changed {
		return v, false, nil
	}
	out, err := json.Marshal(es)
	return out, err == nil, err
}

// placeAt puts v as name in obj below the containers chain (made where
// missing; the first with the prefix pfx). A value there already, of this
// release's shape, is kept.
func placeAt(obj map[string]json.RawMessage, chain []*schema.Node, name string, v json.RawMessage, pfx string) error {
	if len(chain) == 0 {
		if _, have := obj[pfx+name]; !have {
			obj[pfx+name] = v
		}
		return nil
	}
	key := pfx + chain[0].Name
	inner := map[string]json.RawMessage{}
	if raw, ok := obj[key]; ok {
		if err := json.Unmarshal(raw, &inner); err != nil || inner == nil {
			return fmt.Errorf("%s: not a container", chain[0].Name)
		}
	}
	if err := placeAt(inner, chain[1:], name, v, ""); err != nil {
		return err
	}
	out, err := json.Marshal(inner)
	if err != nil {
		return err
	}
	obj[key] = out
	return nil
}

// routingGroups (1.1.0): the routing protocols of 1.0.0, lists of every
// VRF's (bgp, bgp-peer-group, bgp-neighbor by vrf; ospf, ospf-interface by
// version and vrf; isis, isis-interface; route by id) are the main table's
// blocks with their VRFs' inside (routing bgp { vrf <name> { } }, ospf,
// ospf3, isis), and the static routes are keyed by their destination, with
// their gateways (next-hop) and interfaces: of two routes to a destination
// through one gateway the one of the lowest metric is kept. The host (the
// top level) and each virtual firewall.
func routingGroups(obj map[string]json.RawMessage) (bool, error) {
	changed, err := routingOf(obj, "portitor:")
	if err != nil {
		return false, err
	}
	raw, ok := obj["portitor:instance"]
	if !ok {
		return changed, nil
	}
	var insts []map[string]json.RawMessage
	if json.Unmarshal(raw, &insts) != nil {
		return changed, nil
	}
	c := false
	for _, in := range insts {
		ch, err := routingOf(in, "")
		if err != nil {
			return false, err
		}
		c = c || ch
	}
	if c {
		out, err := json.Marshal(insts)
		if err != nil {
			return false, err
		}
		obj["portitor:instance"] = out
	}
	return changed || c, nil
}

type jobj = map[string]any

// routingOf is routingGroups of one object (the top level's members have
// the prefix pfx).
func routingOf(obj map[string]json.RawMessage, pfx string) (bool, error) {
	list := func(name string) ([]jobj, bool) {
		raw, ok := obj[pfx+name]
		if !ok {
			return nil, false
		}
		var es []jobj
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&es) != nil {
			return nil, false
		}
		delete(obj, pfx+name)
		return es, true
	}
	vrfOf := func(e jobj) string {
		v, _ := e["vrf"].(string)
		delete(e, "vrf")
		if v == "" {
			return "main"
		}
		return v
	}
	routing := jobj{}
	if raw, ok := obj[pfx+"routing"]; ok {
		_ = json.Unmarshal(raw, &routing)
	}
	changed := false
	// block is the main table's block of a protocol in routing (made),
	// or its VRF's (made in its vrf list).
	block := func(proto, vrf string) jobj {
		b, _ := routing[proto].(jobj)
		if b == nil {
			b = jobj{}
			routing[proto] = b
		}
		if vrf == "main" {
			return b
		}
		vs, _ := b["vrf"].([]any)
		for _, v := range vs {
			if v, _ := v.(jobj); v["name"] == vrf {
				return v
			}
		}
		v := jobj{"name": vrf}
		b["vrf"] = append(vs, v)
		return v
	}
	add := func(b jobj, name string, e jobj) {
		l, _ := b[name].([]any)
		b[name] = append(l, e)
	}
	merge := func(dst, src jobj) {
		for k, v := range src {
			if _, have := dst[k]; !have {
				dst[k] = v
			}
		}
	}
	if es, ok := list("bgp"); ok {
		changed = true
		for _, e := range es {
			merge(block("bgp", vrfOf(e)), e)
		}
	}
	if es, ok := list("bgp-peer-group"); ok {
		changed = true
		for _, e := range es {
			add(block("bgp", vrfOf(e)), "peer-group", e)
		}
	}
	if es, ok := list("bgp-neighbor"); ok {
		changed = true
		for _, e := range es {
			add(block("bgp", vrfOf(e)), "neighbor", e)
		}
	}
	// An OSPF or IS-IS interface is its interface's VRF's.
	ifVRF := map[string]string{}
	if raw, ok := obj[pfx+"interface"]; ok {
		var ifs []jobj
		_ = json.Unmarshal(raw, &ifs)
		for _, i := range ifs {
			n, _ := i["name"].(string)
			v, _ := i["vrf"].(string)
			ifVRF[n] = v
		}
	}
	vrfOfIface := func(e jobj) string {
		n, _ := e["name"].(string)
		if v := ifVRF[n]; v != "" {
			return v
		}
		return "main"
	}
	ospfName := func(e jobj) string {
		v := fmt.Sprint(e["version"])
		delete(e, "version")
		if v == "3" {
			return "ospf3"
		}
		return "ospf"
	}
	if es, ok := list("ospf"); ok {
		changed = true
		for _, e := range es {
			proto := ospfName(e)
			merge(block(proto, vrfOf(e)), e)
		}
	}
	if es, ok := list("ospf-interface"); ok {
		changed = true
		for _, e := range es {
			proto := ospfName(e)
			add(block(proto, vrfOfIface(e)), "interface", e)
		}
	}
	if es, ok := list("isis"); ok {
		changed = true
		for _, e := range es {
			merge(block("isis", vrfOf(e)), e)
		}
	}
	if es, ok := list("isis-interface"); ok {
		changed = true
		for _, e := range es {
			add(block("isis", vrfOfIface(e)), "interface", e)
		}
	}
	if es, ok := list("route"); ok {
		changed = true
		for _, e := range es {
			vrf := vrfOf(e)
			if vrf == "" {
				vrf = "main"
			}
			dest, _ := e["destination"].(string)
			gw, _ := e["gateway"].(string)
			ifc, _ := e["interface"].(string)
			delete(e, "id")
			delete(e, "destination")
			if dest == "" || gw == "" && ifc == "" {
				slog.Warn("a static route without a destination, or a gateway or interface, left out", "route", e)
				continue
			}
			b := block("static", vrf)
			var route jobj
			rs, _ := b["route"].([]any)
			for _, r := range rs {
				if r, _ := r.(jobj); r["prefix"] == dest {
					route = r
				}
			}
			if route == nil {
				route = jobj{"prefix": dest}
				b["route"] = append(rs, route)
			}
			kind, key, keyName := "next-hop", gw, "gateway"
			if gw == "" {
				kind, key, keyName = "interface", ifc, "interface"
				delete(e, "gateway")
			}
			hs, _ := route[kind].([]any)
			dup := -1
			for i, h := range hs {
				if h, _ := h.(jobj); h[keyName] == key {
					dup = i
				}
			}
			if dup < 0 {
				route[kind] = append(hs, e)
				continue
			}
			metric := func(x jobj) float64 {
				n, _ := strconv.ParseFloat(fmt.Sprint(x["metric"]), 64)
				return n
			}
			old := hs[dup].(jobj)
			slog.Warn("two static routes to one destination through one gateway: the one of the lower metric is kept", "destination", dest, keyName, key)
			if metric(e) < metric(old) {
				hs[dup] = e
			}
		}
	}
	// A VRF's IPAM was the VRF's (vrf <name> ipam-prefix): it is ipam vrf
	// <name> prefix.
	ipamMoved, err := vrfIPAM(obj, pfx)
	if err != nil {
		return false, err
	}
	vpnMoved, err := interfacesVPN(obj, pfx)
	if err != nil {
		return false, err
	}
	if !changed {
		return ipamMoved || vpnMoved, nil
	}
	out, err := json.Marshal(routing)
	if err != nil {
		return false, err
	}
	obj[pfx+"routing"] = out
	return true, nil
}

// interfacesVPN moves the WireGuard and OpenVPN interfaces' settings of
// obj (wg-*, wireguard-peer, ovpn-*) into its vpn container, by the
// interface's name (routingGroups); those of an interface of another type
// go.
func interfacesVPN(obj map[string]json.RawMessage, pfx string) (bool, error) {
	raw, ok := obj[pfx+"interface"]
	if !ok {
		return false, nil
	}
	var ifs []map[string]json.RawMessage
	if json.Unmarshal(raw, &ifs) != nil {
		return false, nil
	}
	vpn := map[string][]map[string]json.RawMessage{}
	changed := false
	for _, i := range ifs {
		// 1.0.0's shape alone: the type was kind.
		var kind string
		v, old := i["kind"]
		if old {
			_ = json.Unmarshal(v, &kind)
		}
		for list, pre := range map[string]string{"wireguard": "wg-", "openvpn": "ovpn-"} {
			e := map[string]json.RawMessage{}
			for k, v := range i {
				switch {
				case strings.HasPrefix(k, pre):
					e[strings.TrimPrefix(k, pre)] = v
				case pre == "wg-" && k == "wireguard-peer":
					e["peer"] = v
				default:
					continue
				}
				delete(i, k)
				changed = true
			}
			if old && kind == list {
				e["interface"] = i["name"]
				vpn[list] = append(vpn[list], e)
				changed = true
			}
		}
	}
	if !changed {
		return false, nil
	}
	out, err := json.Marshal(ifs)
	if err != nil {
		return false, err
	}
	obj[pfx+"interface"] = out
	if len(vpn) > 0 {
		c := map[string]json.RawMessage{}
		if raw, ok := obj[pfx+"vpn"]; ok {
			_ = json.Unmarshal(raw, &c)
		}
		for list, es := range vpn {
			var have []map[string]json.RawMessage
			if raw, ok := c[list]; ok {
				_ = json.Unmarshal(raw, &have)
			}
			b, err := json.Marshal(append(have, es...))
			if err != nil {
				return false, err
			}
			c[list] = b
		}
		b, err := json.Marshal(c)
		if err != nil {
			return false, err
		}
		obj[pfx+"vpn"] = b
	}
	return true, nil
}

// vrfIPAM moves the VRFs' ipam-prefix and ipam-address lists of obj into
// its ipam container's vrf list (routingGroups).
func vrfIPAM(obj map[string]json.RawMessage, pfx string) (bool, error) {
	raw, ok := obj[pfx+"vrf"]
	if !ok {
		return false, nil
	}
	var vrfs []map[string]json.RawMessage
	if json.Unmarshal(raw, &vrfs) != nil {
		return false, nil
	}
	var moved []jobj
	for _, v := range vrfs {
		e := jobj{}
		for old, name := range map[string]string{"ipam-prefix": "prefix", "ipam-address": "address"} {
			if l, ok := v[old]; ok {
				e[name] = l
				delete(v, old)
			}
		}
		if len(e) > 0 {
			e["name"] = v["name"]
			moved = append(moved, e)
		}
	}
	if len(moved) == 0 {
		return false, nil
	}
	out, err := json.Marshal(vrfs)
	if err != nil {
		return false, err
	}
	obj[pfx+"vrf"] = out
	ipam := jobj{}
	if raw, ok := obj[pfx+"ipam"]; ok {
		_ = json.Unmarshal(raw, &ipam)
	}
	list, _ := ipam["vrf"].([]any)
	for _, e := range moved {
		list = append(list, e)
	}
	ipam["vrf"] = list
	b, err := json.Marshal(ipam)
	if err != nil {
		return false, err
	}
	obj[pfx+"ipam"] = b
	return true, nil
}

// dropVFFirewall (1.1.0): a virtual firewall named the firewall it runs
// on (firewall, a leafref); it runs on the configuration's firewall, and
// firewall is its rules' container now.
func dropVFFirewall(obj map[string]json.RawMessage) (bool, error) {
	raw, ok := obj["portitor:instance"]
	if !ok {
		return false, nil
	}
	var insts []map[string]json.RawMessage
	if json.Unmarshal(raw, &insts) != nil {
		return false, nil // readObject says what is wrong with it
	}
	changed := false
	for _, in := range insts {
		if v, ok := in["firewall"]; ok && len(v) > 0 && v[0] == '"' {
			delete(in, "firewall")
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	out, err := json.Marshal(insts)
	if err != nil {
		return false, err
	}
	obj["portitor:instance"] = out
	return true, nil
}

// hostToRoot (1.1.0): the firewall's host was the instance with is-default
// true; its configuration is the top level now, its name hostname, and
// its firewall the tree's (one per tree). Its lists join those of the
// same name there (the firewall's DNS templates, which were the top
// level's already).
func hostToRoot(obj map[string]json.RawMessage) (bool, error) {
	const pfx = "portitor:"
	raw, ok := obj[pfx+"instance"]
	if !ok {
		return false, nil
	}
	var insts []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &insts); err != nil {
		return false, nil // readObject says what is wrong with it
	}
	host := -1
	for i, in := range insts {
		if string(in["is-default"]) == "true" {
			if host >= 0 {
				return false, fmt.Errorf("the configuration has two hosts (default virtual firewalls): this release keeps one firewall's configuration")
			}
			host = i
		}
	}
	if host < 0 {
		return false, nil
	}
	if _, ok := obj[pfx+"hostname"]; ok {
		return false, fmt.Errorf("the configuration has its host at the top level and as a virtual firewall")
	}
	for name, v := range insts[host] {
		switch name {
		case "is-default", "firewall":
			continue
		case "name":
			obj[pfx+"hostname"] = v
			continue
		}
		key := pfx + name
		if strings.Contains(name, ":") {
			key = name
		}
		have, ok := obj[key]
		if !ok {
			obj[key] = v
			continue
		}
		// Lists of the same name: the host's entries join the top
		// level's (keys are unique across both: confcheck kept them so).
		var a, b []json.RawMessage
		if json.Unmarshal(have, &a) != nil || json.Unmarshal(v, &b) != nil {
			return false, fmt.Errorf("the host's %s and the top level's can't be joined", name)
		}
		joined, err := json.Marshal(append(a, b...))
		if err != nil {
			return false, err
		}
		obj[key] = joined
	}
	insts = append(insts[:host], insts[host+1:]...)
	if len(insts) == 0 {
		delete(obj, pfx+"instance")
	} else {
		b, err := json.Marshal(insts)
		if err != nil {
			return false, err
		}
		obj[pfx+"instance"] = b
	}
	return true, nil
}

// MigrateIDPaths moves the kept ids' paths of a tree hostToRoot moved: an
// entry of the host instance (named host) is now at the top level, and the
// host's own row is the top level's ("/"). It reports whether it moved
// any; paths of this release's shape are left alone.
func MigrateIDPaths(paths []string, host string, move func(from, to string)) bool {
	if host == "" {
		return false
	}
	prefix := "/instance[name=" + quoteKey(host) + "]"
	moved := false
	for _, p := range paths {
		switch {
		case p == prefix:
			move(p, "/")
		case strings.HasPrefix(p, prefix+"/"):
			move(p, strings.TrimPrefix(p, prefix))
		default:
			continue
		}
		moved = true
	}
	return moved
}

// haToClusterLeaves are the leaves an HA pair's were named by before 1.1.0,
// which made it a firewall cluster: the firewall's and the interface's.
var haToClusterLeaves = map[string]string{
	"ha-primary":        "cluster-primary",
	"ha-secret":         "cluster-secret",
	"ha-epoch":          "cluster-epoch",
	"ha-witness":        "cluster-witness",
	"ha-preempt":        "cluster-preempt",
	"ha-witness-secret": "cluster-witness-secret",
	"ha-role":           "cluster-role",
	"ha-gateway":        "cluster-gateway",
	"ha-monitor":        "cluster-monitor",
}

// haToCluster (1.1.0): the firewalls' and interfaces' ha-* leaves are
// cluster-*, and an interface's role ha_link is cluster_link. Interfaces
// are the host's (the top level, after hostToRoot) and each virtual
// firewall's.
func haToCluster(obj map[string]json.RawMessage) (bool, error) {
	const pfx = "portitor:"
	changed := false
	lists := func(raw json.RawMessage, fn func(e map[string]json.RawMessage) bool) (json.RawMessage, bool) {
		var es []map[string]json.RawMessage
		if json.Unmarshal(raw, &es) != nil {
			return raw, false // readObject says what is wrong with it
		}
		c := false
		for _, e := range es {
			c = fn(e) || c
		}
		if !c {
			return raw, false
		}
		out, err := json.Marshal(es)
		if err != nil {
			return raw, false
		}
		return out, true
	}
	leaves := func(e map[string]json.RawMessage) bool {
		c := false
		for old, name := range haToClusterLeaves {
			v, ok := e[old]
			if !ok {
				continue
			}
			if _, have := e[name]; !have {
				if old == "ha-role" && string(v) == `"ha_link"` {
					v = json.RawMessage(`"cluster_link"`)
				}
				e[name] = v
			}
			delete(e, old)
			c = true
		}
		return c
	}
	for _, name := range []string{"firewall", "interface"} {
		if raw, ok := obj[pfx+name]; ok {
			if out, c := lists(raw, leaves); c {
				obj[pfx+name], changed = out, true
			}
		}
	}
	if raw, ok := obj[pfx+"instance"]; ok {
		out, c := lists(raw, func(in map[string]json.RawMessage) bool {
			raw, ok := in["interface"]
			if !ok {
				return false
			}
			out, c := lists(raw, leaves)
			if c {
				in["interface"] = out
			}
			return c
		})
		if c {
			obj[pfx+"instance"], changed = out, true
		}
	}
	return changed, nil
}

// portalHAToCluster (1.1.0): the manager's ha-firewall list is cluster.
func portalHAToCluster(obj map[string]json.RawMessage) (bool, error) {
	const old, name = "portitor-portal:ha-firewall", "portitor-portal:cluster"
	v, ok := obj[old]
	if !ok {
		return false, nil
	}
	if _, have := obj[name]; !have {
		obj[name] = v
	}
	delete(obj, old)
	return true, nil
}

// renamedValue is v of the leaf name in this release: a value of before
// 1.1.0 given under the leaf's old name, until 1.2.0.
func renamedValue(name, v string) string {
	if name == "cluster-role" && v == "ha_link" {
		return "cluster_link"
	}
	return v
}

// MoveIDPaths moves the kept ids' paths (XPath, Path.String) of a tree
// moveObject moved: an entry px:moved-from put below containers is at its
// new path. It reports whether it moved any; paths of this release's shape
// are left alone.
func MoveIDPaths(root *schema.Node, paths []string, move func(from, to string)) bool {
	moved := false
	for _, p := range paths {
		if q, ok := movedPath(root, p); ok {
			move(p, q)
			moved = true
		}
	}
	return moved
}

// movedPath is the XPath p with the moves of px:moved-from, and whether
// it changed; a VRF's IPAM of 1.0.0 (vrf[name=x]/ipam-prefix) is ipam's
// (ipam/vrf[name=x]/prefix).
func movedPath(root *schema.Node, p string) (string, bool) {
	q, changed := movedSteps(root, p)
	// A WireGuard interface's peers: vpn/wireguard[interface=x]/peer.
	if i := strings.Index(q, "/interface[name="); i >= 0 {
		rest := q[i+len("/interface[name="):]
		if j := strings.Index(rest, "]/wireguard-peer["); j >= 0 {
			return q[:i] + "/vpn/wireguard[interface=" + rest[:j] + "]/peer[" + rest[j+len("]/wireguard-peer["):], true
		}
	}
	if i := strings.Index(q, "/routing/vrf["); i >= 0 {
		rest := q[i+len("/routing/vrf["):]
		if j := strings.Index(rest, "]/ipam-"); j >= 0 {
			name, tail := rest[:j], rest[j+len("]/ipam-"):]
			return q[:i] + "/ipam/vrf[" + name + "]/" + tail, true
		}
	}
	return q, changed
}

func movedSteps(root *schema.Node, p string) (string, bool) {
	elems, ok := splitXPath(p)
	if !ok {
		return p, false
	}
	var b strings.Builder
	at := root
	changed := false
	for _, e := range elems {
		if at == nil {
			b.WriteString("/" + e.name + e.keys)
			continue
		}
		c := at.Child(e.name)
		if c != nil && c.Kind == schema.Container && e.keys != "" {
			c = nil // a list of before, a container now (firewall)
		}
		if c == nil {
			if r := at.Renamed(e.name); r != nil {
				c, changed = r, true
				e.name = r.Name
			}
		}
		if c == nil {
			if t := at.Moved(e.name); t != nil {
				var chain []string
				for x := t.Parent; x != at; x = x.Parent {
					chain = append(chain, x.Name)
				}
				slices.Reverse(chain)
				for _, name := range chain {
					b.WriteString("/" + name)
				}
				c, changed = t, true
				e.name = t.Name
			}
		}
		b.WriteString("/" + e.name + e.keys)
		at = c
	}
	return b.String(), changed
}

type xpathElem struct {
	name string
	keys string // its [k=v]... as written
}

// splitXPath splits a Path.String into its steps, keys quoted with ' as
// quoteKey writes them.
func splitXPath(p string) ([]xpathElem, bool) {
	if !strings.HasPrefix(p, "/") || p == "/" {
		return nil, false
	}
	var out []xpathElem
	i := 1
	for i <= len(p) {
		j := i
		for j < len(p) && p[j] != '/' && p[j] != '[' {
			j++
		}
		e := xpathElem{name: p[i:j]}
		k := j
		for k < len(p) && p[k] == '[' {
			quoted := false
			for k++; k < len(p); k++ {
				if p[k] == '\\' && quoted {
					k++
					continue
				}
				if p[k] == '\'' {
					quoted = !quoted
				}
				if p[k] == ']' && !quoted {
					break
				}
			}
			if k >= len(p) {
				return nil, false
			}
			k++
		}
		e.keys = p[j:k]
		out = append(out, e)
		if k >= len(p) {
			break
		}
		if p[k] != '/' {
			return nil, false
		}
		i = k + 1
	}
	return out, true
}
