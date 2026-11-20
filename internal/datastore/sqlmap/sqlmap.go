// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sqlmap maps the configuration tree onto rows, as the px:
// extensions of the YANG modules say: a list is a table (px:table), its
// entries rows under their parent's row (px:parent-column), in order
// (px:position); a leaf is a column of its name, or of a row id
// (px:column) of the entry a leafref names; a nested list is a JSON column
// (px:json). The rows are portitor-config's code's view of the
// configuration (package confview, Rows) and what its imports make it
// with (Adder); there are no tables behind them. The entries' ids are
// kept by path (IDs, the table config_ids).
package sqlmap

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/schema"
)

// Mapping is the schema's tables.
type Mapping struct {
	root   *schema.Node
	tables []*table // parents before children
	byList map[*schema.Node]*table
	// rootTable is the top level's own row (the module's px:table: the
	// host's instance row), nil without one. The lists below it with a
	// px:parent-column are its children; those without are of no row.
	rootTable *table
	// via are the lists of no table whose entries stand for the entry their
	// key leaf names as the parent of the rows below them (px:parent-via:
	// ipam vrf <name> for the VRF's row).
	via map[*schema.Node]*schema.Node
}

type table struct {
	s         *schema.Node
	name      string
	singleton int64
	parent    *table // the nearest table above; nil at the root
	parentCol string
	// dir are the containers between the parent's row (or the root) and
	// the list: a list moved into a container stays the row's child.
	dir      []string
	position string
	cols     []*col
	jsons    []*jsonCol
	// container: the table's row is a container's (px:table on a
	// container that is no px:singleton), there when the container is.
	container bool
	// fixed are columns of constant values (px:fixed "version=2;vrf_id="),
	// nil for an empty one.
	fixed map[string]any
	// inherit are columns whose values are the nearest row's above that
	// has them (px:inherit "vrf_id": a neighbour's VRF, its BGP block's).
	inherit []string
	// fromParent are columns whose values are a leaf of the nearest entry
	// above (px:from-parent "destination=prefix": a next hop's route's).
	fromParent map[string]string
	// fromParentRef are columns whose values are the row id of what a
	// leafref leaf of the nearest entry above that has it names
	// (px:from-parent-ref "vrf_id=name": a VRF's static route's VRF).
	fromParentRef map[string]string
	// extras are lists whose entries' leaves are columns of the row of the
	// entry they name (px:same-row-as: vpn wireguard <interface>).
	extras []*extra
}

// extra is a list whose entries add columns to the rows of the entries
// their key leaf names (px:same-row-as).
type extra struct {
	list  *schema.Node
	leaf  *schema.Node // the key leaf, a leafref to t's list
	cols  []*col
	jsons []*jsonCol
}

type colKind uint8

const (
	plain colKind = iota
	leafList
	ref // a row id of the entry a leafref names
)

type col struct {
	leaf *schema.Node
	// dir are the containers between the row's entry and the leaf: a
	// leaf of a container is a column of the entry's row.
	dir       []string
	column    string
	kind      colKind
	target    *table // ref: the referenced list's table
	nullValue string
	nullable  bool
}

type jsonCol struct {
	list   *schema.Node
	dir    []string
	column string
	isMap  bool
}

// New maps the schema's tables.
func New(root *schema.Node) (*Mapping, error) {
	m := &Mapping{root: root, byList: map[*schema.Node]*table{}, via: map[*schema.Node]*schema.Node{}}
	var sameRow []*schema.Node
	// above are the tables above, nearest last (px:parent-table).
	var walk func(s *schema.Node, parent *table, dir []string, above []*table) error
	walk = func(s *schema.Node, parent *table, dir []string, above []*table) error {
		for _, c := range s.Children {
			if !c.IsDir() || c.State {
				continue
			}
			name, ok := c.Ext["table"]
			if !ok {
				if _, nested := c.Ext["json"]; nested {
					continue
				}
				if _, nested := c.Ext["json-map"]; nested {
					continue
				}
				if leaf := c.Ext["same-row-as"]; leaf != "" {
					sameRow = append(sameRow, c)
					// Its entries stand for the entry they name as the
					// parent of the rows below them too (its peers).
					if k := c.Child(leaf); k != nil {
						m.via[c] = k
					}
				}
				if leaf := c.Ext["parent-via"]; leaf != "" {
					k := c.Child(leaf)
					if k == nil {
						return fmt.Errorf("%s: px:parent-via names no leaf", c.Path())
					}
					m.via[c] = k
				}
				if err := walk(c, parent, append(slices.Clone(dir), c.Name), above); err != nil {
					return err
				}
				continue
			}
			t := &table{s: c, name: name, parent: parent, parentCol: c.Ext["parent-column"], position: c.Ext["position"], dir: dir}
			if id, ok := c.Ext["singleton"]; ok {
				t.singleton, _ = strconv.ParseInt(id, 10, 64)
			} else if c.Kind == schema.Container {
				t.container = true
			}
			if pt := c.Ext["parent-table"]; pt != "" {
				t.parent = nil
				for i := len(above) - 1; i >= 0; i-- {
					if above[i].name == pt {
						t.parent = above[i]
						break
					}
				}
				if t.parent == nil {
					for _, x := range m.tables {
						if x.name == pt {
							t.parent = x // a table elsewhere (px:parent-via's)
						}
					}
				}
				if t.parent == nil {
					return fmt.Errorf("%s: px:parent-table %s is not above it", c.Path(), pt)
				}
			}
			if f := c.Ext["fixed"]; f != "" {
				t.fixed = map[string]any{}
				for kv := range strings.SplitSeq(f, ";") {
					k, v, _ := strings.Cut(kv, "=")
					if v == "" {
						t.fixed[k] = nil
					} else if n, err := strconv.ParseInt(v, 10, 64); err == nil {
						t.fixed[k] = n
					} else {
						t.fixed[k] = v
					}
				}
			}
			if f := c.Ext["inherit"]; f != "" {
				t.inherit = strings.Fields(f)
			}
			if f := c.Ext["from-parent-ref"]; f != "" {
				t.fromParentRef = map[string]string{}
				for kv := range strings.SplitSeq(f, ";") {
					k, v, _ := strings.Cut(kv, "=")
					t.fromParentRef[k] = v
				}
			}
			if f := c.Ext["from-parent"]; f != "" {
				t.fromParent = map[string]string{}
				for kv := range strings.SplitSeq(f, ";") {
					k, v, _ := strings.Cut(kv, "=")
					t.fromParent[k] = v
				}
			}
			if t.parent != nil && t.parent == m.rootTable && t.parentCol == "" {
				t.parent = nil
			}
			if t.parent != nil && t.parentCol == "" {
				return fmt.Errorf("%s: a table below %s needs px:parent-column", c.Path(), parent.name)
			}
			m.tables = append(m.tables, t)
			m.byList[c] = t
			if err := walk(c, t, nil, append(slices.Clone(above), t)); err != nil {
				return err
			}
		}
		return nil
	}
	if name, ok := root.Ext["table"]; ok {
		m.rootTable = &table{s: root, name: name}
		m.tables = append(m.tables, m.rootTable)
		m.byList[root] = m.rootTable
	}
	var top []*table
	if m.rootTable != nil {
		top = []*table{m.rootTable}
	}
	if err := walk(root, m.rootTable, nil, top); err != nil {
		return nil, err
	}
	for _, t := range m.tables {
		if err := m.collect(t, t.s, nil); err != nil {
			return nil, err
		}
	}
	// The lists whose leaves are another entry's row's columns.
	for _, l := range sameRow {
		k := l.Child(l.Ext["same-row-as"])
		if k == nil || len(k.Type.Leafrefs()) == 0 {
			return nil, fmt.Errorf("%s: px:same-row-as names no leafref", l.Path())
		}
		tgt := datastore.LeafrefTarget(k, k.Type.Leafrefs()[0])
		t := m.byList[tgt.Parent]
		if tgt == nil || t == nil {
			return nil, fmt.Errorf("%s: px:same-row-as: no table's entry", l.Path())
		}
		x := &extra{list: l, leaf: k}
		tmp := &table{s: l}
		if err := m.collect(tmp, l, nil); err != nil {
			return nil, err
		}
		for _, c := range tmp.cols {
			if c.leaf != k {
				x.cols = append(x.cols, c)
			}
		}
		x.jsons = tmp.jsons
		t.extras = append(t.extras, x)
	}
	return m, nil
}

// collect gives t the columns of s's leaves and JSON lists, and of those
// of its containers that are no table (dir the containers' names).
func (m *Mapping) collect(t *table, s *schema.Node, dir []string) error {
	for _, c := range s.Children {
		switch {
		case c.State:
		case c.Kind == schema.Leaf || c.Kind == schema.LeafList:
			cl, err := m.column(c)
			if err != nil {
				return err
			}
			cl.dir = dir
			t.cols = append(t.cols, cl)
		case c.Ext["json"] != "":
			t.jsons = append(t.jsons, &jsonCol{list: c, column: c.Ext["json"], dir: dir})
		case c.Ext["json-map"] != "":
			t.jsons = append(t.jsons, &jsonCol{list: c, column: c.Ext["json-map"], isMap: true, dir: dir})
		case c.Kind == schema.Container && c.Ext["table"] == "":
			if err := m.collect(t, c, append(slices.Clone(dir), c.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// dirNode is the container dir below n, nil when it isn't there.
func dirNode(n *datastore.Node, dir []string) *datastore.Node {
	for _, name := range dir {
		if n == nil {
			return nil
		}
		n = n.Containers[name]
	}
	return n
}

// ensureDir is the container dir below n, made where missing.
func ensureDir(n *datastore.Node, dir []string) *datastore.Node {
	for _, name := range dir {
		n = n.AddContainer(n.S.Child(name))
	}
	return n
}

// pruneDirs removes the containers below n left empty (no tables').
func pruneDirs(n *datastore.Node) {
	for name, c := range n.Containers {
		if c.S.Ext["table"] != "" {
			continue
		}
		pruneDirs(c)
		if c.Empty() {
			delete(n.Containers, name)
		}
	}
}

func (m *Mapping) column(s *schema.Node) (*col, error) {
	c := &col{leaf: s, column: strings.ReplaceAll(s.Name, "-", "_"), nullValue: s.Ext["null-value"]}
	_, c.nullable = s.Ext["nullable"]
	if s.Kind == schema.LeafList {
		c.kind = leafList
	}
	idCol, isID := s.Ext["column"]
	if !isID {
		return c, nil
	}
	c.column = idCol
	if len(s.Type.Leafrefs()) == 0 || s.Kind == schema.LeafList || !strings.HasSuffix(idCol, "_id") {
		// A plain leaf (or a leaf-list, names in JSON; or a leafref whose
		// column holds the name, not a row id: not *_id) in a column of
		// another name.
		return c, nil
	}
	var path string
	if refs := s.Type.Leafrefs(); len(refs) > 0 {
		path = refs[0]
	}
	tgt := datastore.LeafrefTarget(s, path)
	if tgt == nil || m.byList[tgt.Parent] == nil {
		return nil, fmt.Errorf("%s: px:column without a reference to a table's entry", s.Path())
	}
	c.kind, c.target = ref, m.byList[tgt.Parent]
	return c, nil
}

// Index maps a tree's entries (and the singleton containers) to their
// rows' ids.
type Index map[*datastore.Node]int64

// keyOf is the value a reference leaf takes for the entry tgt: the key
// its path ends at.
func keyOf(tgt *datastore.Node, leaf *schema.Node) string {
	// The first of its paths whose leaf tgt has (a link's end: an
	// instance's name, or the host's hostname).
	for _, p := range leaf.Type.Leafrefs() {
		parts := strings.Split(p, "/")
		if v, ok := tgt.Leaves[parts[len(parts)-1]]; ok {
			return v
		}
	}
	return ""
}

// Source is where the mapping gets what lives outside the tree: the ids kept
// for its entries.
type Source interface {
	// IDs are the ids kept by path.
	IDs() (IDs, error)
}

// zero is a leaf's value when absent: its default, or its type's zero.
func zero(s *schema.Node) string {
	if s.HasDefault {
		return s.Default
	}
	switch {
	case s.Type.Kind == "boolean":
		return "false"
	case s.Type.Numeric():
		return "0"
	}
	return ""
}

// leafValue is a column's value as a leaf, and whether the leaf is set:
// a value that is the leaf's default (or zero) is left out, NULL too.
func leafValue(c *col, v any) (string, bool) {
	if v == nil {
		return "", false
	}
	var s string
	switch x := v.(type) {
	case bool:
		s = strconv.FormatBool(x)
	case int64:
		s = strconv.FormatInt(x, 10)
		if c.leaf.Type.Kind == "boolean" {
			s = strconv.FormatBool(x != 0)
		}
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case []byte:
		s = string(x)
	case string:
		s = x
	case time.Time:
		s = x.UTC().Format(time.RFC3339)
	default:
		s = fmt.Sprint(x)
	}
	if c.leaf.Type.Kind == "boolean" {
		switch s {
		case "1":
			s = "true"
		case "0":
			s = "false"
		}
	}
	// An empty column is no value too, also where the leaf has a default:
	// the CRUD stored "" for the default of some.
	if !c.nullable && !c.leaf.IsKey() && !c.leaf.Mandatory && (s == zero(c.leaf) || s == "") {
		return "", false
	}
	return s, true
}

func listValue(v any) []string {
	var text string
	switch x := v.(type) {
	case string:
		text = x
	case []byte:
		text = string(x)
	default:
		return nil
	}
	var out []string
	if json.Unmarshal([]byte(text), &out) != nil {
		return nil
	}
	return out
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	case []byte:
		n, _ := strconv.ParseInt(string(x), 10, 64)
		return n
	}
	return 0
}

func readJSONColumn(n *datastore.Node, j *jsonCol, v any) error {
	var text string
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		text = x
	case []byte:
		text = string(x)
	}
	if j.isMap {
		var obj map[string]string
		if err := json.Unmarshal([]byte(text), &obj); err != nil {
			return err
		}
		for k, val := range obj {
			n.AddEntry(j.list, map[string]string{"name": k, "value": val})
		}
		return nil
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(text), &arr); err != nil {
		return err
	}
	for _, obj := range arr {
		leaves := map[string]string{}
		for _, c := range j.list.Children {
			v, ok := obj[strings.ReplaceAll(c.Name, "-", "_")]
			if !ok || v == nil {
				continue
			}
			s := fmt.Sprint(v)
			if f, isNum := v.(float64); isNum {
				s = strconv.FormatFloat(f, 'f', -1, 64)
			}
			_, nullable := c.Ext["nullable"]
			if !c.IsKey() && !nullable && s == zero(c) {
				continue
			}
			leaves[c.Name] = s
		}
		for _, k := range j.list.Keys {
			if _, ok := leaves[k]; !ok {
				leaves[k] = zero(j.list.Child(k))
			}
		}
		n.AddEntry(j.list, leaves)
	}
	return nil
}

func pathKey(root *schema.Node, n *datastore.Node) string {
	if n.Parent == nil {
		return "/" // the top level's own row
	}
	return datastore.PathOf(n).String(root)
}

// columns are the row of entry e (at pos in its list). Its references to
// other entries are 0 or NULL where those have no row yet, unless strict.
func (m *Mapping) columns(t *table, tree *datastore.Tree, e *datastore.Node, pos int, idx Index, strict bool) (map[string]any, error) {
	out := map[string]any{}
	if t.parent != nil {
		pid, ok := idx[m.parentEntry(tree, t, e)]
		if !ok {
			return nil, fmt.Errorf("%s: its parent has no row", pathKey(m.root, e))
		}
		out[t.parentCol] = pid
	}
	if t.position != "" {
		out[t.position] = int64(pos)
	}
	for _, c := range t.cols {
		var v string
		var set bool
		var vs []string
		if d := dirNode(e, c.dir); d != nil {
			v, set = d.Leaves[c.leaf.Name]
			vs = d.LeafLists[c.leaf.Name]
		}
		switch c.kind {
		case plain:
			out[c.column] = columnValue(c, v, set)
		case leafList:
			if vs == nil {
				vs = []string{}
			}
			b, _ := json.Marshal(vs)
			out[c.column] = string(b)
		}
	}
	for _, j := range t.jsons {
		out[j.column] = jsonColumn(dirNode(e, j.dir), j)
	}
	for k, v := range t.fixed {
		out[k] = v
	}
	for col, leaf := range t.fromParent {
		for p := e.Parent; p != nil; p = p.Parent {
			if p.IsEntry() {
				out[col] = p.Leaves[leaf]
				break
			}
		}
	}
	if err := m.fromParentRefs(t, tree, e, idx, strict, out); err != nil {
		return nil, err
	}
	r, err := m.refColumns(t, tree, e, idx, strict)
	if err != nil {
		return nil, err
	}
	for k, v := range r {
		out[k] = v
	}
	return out, nil
}

// fromParentRefs sets out's px:from-parent-ref columns of e.
func (m *Mapping) fromParentRefs(t *table, tree *datastore.Tree, e *datastore.Node, idx Index, strict bool, out map[string]any) error {
	for col, leaf := range t.fromParentRef {
		out[col] = nil
		for p := e.Parent; p != nil; p = p.Parent {
			s := p.S.Child(leaf)
			if !p.IsEntry() || s == nil || len(s.Type.Leafrefs()) == 0 {
				continue
			}
			tgt := tree.Referenced(p, s, p.Leaves[leaf])
			if tgt == nil {
				return fmt.Errorf("%s: %q doesn't name a %s", pathKey(m.root, p)+"/"+leaf, p.Leaves[leaf], s.Name)
			}
			if id, ok := idx[tgt]; ok {
				out[col] = id
			} else if strict {
				return fmt.Errorf("%s: %s has no row", pathKey(m.root, e), pathKey(m.root, tgt))
			} else {
				out[col] = int64(0)
			}
			break
		}
	}
	return nil
}

// parentEntry is the entry or container above e whose row is the parent
// row of e's table t: above the containers it may be in, and the rows of
// other tables (px:parent-table); an entry of a px:parent-via list stands
// for the entry it names.
func (m *Mapping) parentEntry(tree *datastore.Tree, t *table, e *datastore.Node) *datastore.Node {
	for p := e.Parent; p != nil; p = p.Parent {
		if k := m.via[p.S]; k != nil && p.IsEntry() {
			return tree.Referenced(p, k, p.Leaves[k.Name])
		}
		if p.Parent == nil {
			return p
		}
		pt := m.byList[p.S]
		if pt == nil || (!p.IsEntry() && !pt.container && pt.singleton == 0) {
			continue
		}
		if t == nil || t.parent == nil || pt == t.parent || pt.name == t.parent.name {
			return p
		}
	}
	return nil
}

// refColumns are the columns of e's references to other entries. Without
// strict, a reference to an entry without a row yet is NULL (or 0).
func (m *Mapping) refColumns(t *table, tree *datastore.Tree, e *datastore.Node, idx Index, strict bool) (map[string]any, error) {
	out := map[string]any{}
	for _, c := range t.cols {
		if c.kind != ref {
			continue
		}
		var v string
		var set bool
		if d := dirNode(e, c.dir); d != nil {
			v, set = d.Leaves[c.leaf.Name]
		}
		if !set || (c.nullValue != "" && v == c.nullValue) {
			out[c.column] = nil
			continue
		}
		holder := e
		if d := dirNode(e, c.dir); d != nil {
			holder = d
		}
		tgt := tree.Referenced(holder, c.leaf, v)
		if tgt == nil {
			return nil, fmt.Errorf("%s: %q doesn't name a %s", pathKey(m.root, e)+"/"+c.leaf.Name, v, c.target.s.Name)
		}
		id, ok := idx[tgt]
		if !ok {
			if strict {
				return nil, fmt.Errorf("%s: %s has no row", pathKey(m.root, e), pathKey(m.root, tgt))
			}
			id = 0
		}
		out[c.column] = id
	}
	return out, nil
}

// columnValue is a leaf's value for its column.
func columnValue(c *col, v string, set bool) any {
	if !set {
		if c.nullable {
			return nil
		}
		v = zero(c.leaf)
	}
	return typed(c.leaf, v)
}

func typed(s *schema.Node, v string) any {
	switch {
	case s.Type.Kind == "boolean":
		return v == "true"
	case s.Type.Numeric():
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return v
}

func jsonColumn(e *datastore.Node, j *jsonCol) string {
	var es []*datastore.Node
	if e != nil {
		es = e.Lists[j.list.Name]
	}
	if j.isMap {
		obj := map[string]string{}
		for _, x := range es {
			obj[x.Leaves["name"]] = x.Leaves["value"]
		}
		b, _ := json.Marshal(obj)
		return string(b)
	}
	arr := make([]ordered, 0, len(es))
	for _, x := range es {
		obj := ordered{}
		for _, c := range j.list.Children {
			v, set := x.Leaves[c.Name]
			_, nullable := c.Ext["nullable"]
			if !set {
				if nullable {
					continue
				}
				v = zero(c)
			}
			obj = append(obj, kv{strings.ReplaceAll(c.Name, "-", "_"), typed(c, v)})
		}
		arr = append(arr, obj)
	}
	b, _ := json.Marshal(arr)
	return string(b)
}

type kv struct {
	k string
	v any
}

// ordered is a JSON object with its members in order.
type ordered []kv

func (o ordered) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(m.k)
		v, err := json.Marshal(m.v)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// Row is a table's row made from an entry: its columns by name.
type Row map[string]any

// Rows makes the rows of t: what the builder and the readers of the
// configuration read (package confview).
// Rows have the ids of ids (a list keyed by id has its own; an entry ids
// doesn't know gets one above them), and references the ids of the rows
// they name.
func (m *Mapping) Rows(tree *datastore.Tree, ids IDs) (map[string][]Row, Index, error) {
	idx := Index{}
	next := map[string]int64{}
	maps.Copy(next, ids.max)
	out := map[string][]Row{}
	type entry struct {
		n   *datastore.Node
		t   *table
		row Row
	}
	var entries []entry
	// Ids first: a list keyed by id keeps its own, others theirs of ids,
	// and new ones count on from the largest of those.
	m.walkEntries(tree.Root, func(e *datastore.Node, t *table) {
		if t.singleton != 0 {
			idx[e] = t.singleton
			return
		}
		if v, ok := e.Leaves["id"]; ok && slices.Contains(t.s.Keys, "id") {
			idx[e] = toInt(v)
			next[t.name] = max(next[t.name], idx[e])
			return
		}
		if r, ok := ids.byPath[pathKey(m.root, e)]; ok && r.tbl == t.name {
			idx[e] = r.id
		}
	})
	rowOf := map[*datastore.Node]Row{}
	var walk func(n *datastore.Node) error
	walk = func(n *datastore.Node) error {
		for _, s := range n.S.Children {
			if s.State {
				continue
			}
			t := m.byList[s]
			if t == nil {
				if c := n.Containers[s.Name]; c != nil && s.Kind == schema.Container {
					if err := walk(c); err != nil {
						return err
					}
				}
				// A list of no table (px:parent-via, px:same-row-as): the
				// tables below its entries.
				if s.Kind == schema.List && s.Ext["json"] == "" && s.Ext["json-map"] == "" {
					for _, e := range n.Lists[s.Name] {
						if err := walk(e); err != nil {
							return err
						}
					}
				}
				continue
			}
			var nodes []*datastore.Node
			switch {
			case t.singleton != 0:
				nodes = []*datastore.Node{n.Containers[s.Name]}
			case t.container:
				if c := n.Containers[s.Name]; c != nil {
					nodes = []*datastore.Node{c}
				}
			default:
				nodes = n.Lists[s.Name]
			}
			for pos, e := range nodes {
				if _, ok := idx[e]; !ok {
					next[t.name]++
					idx[e] = next[t.name]
				}
				row, err := m.columns(t, tree, e, pos, idx, false)
				if err != nil {
					return err
				}
				row["id"] = idx[e]
				entries = append(entries, entry{e, t, row})
				rowOf[e] = row
				if err := walk(e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if t := m.rootTable; t != nil {
		if _, ok := idx[tree.Root]; !ok {
			next[t.name]++
			idx[tree.Root] = next[t.name]
		}
		row, err := m.columns(t, tree, tree.Root, 0, idx, false)
		if err != nil {
			return nil, nil, err
		}
		row["id"] = idx[tree.Root]
		entries = append(entries, entry{tree.Root, t, row})
		rowOf[tree.Root] = row
	}
	if err := walk(tree.Root); err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		refs, err := m.refColumns(e.t, tree, e.n, idx, true)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range refs {
			e.row[k] = v
		}
		if err := m.fromParentRefs(e.t, tree, e.n, idx, true, e.row); err != nil {
			return nil, nil, err
		}
	}
	// The columns other lists' entries give a row (px:same-row-as).
	for _, t := range m.tables {
		for _, x := range t.extras {
			var each func(n *datastore.Node) error
			each = func(n *datastore.Node) error {
				return m.eachOf(n, x.list, func(xe *datastore.Node) error {
					tgt := tree.Referenced(xe, x.leaf, xe.Leaves[x.leaf.Name])
					row := rowOf[tgt]
					if row == nil {
						return fmt.Errorf("%s: %q names no %s", pathKey(m.root, xe), xe.Leaves[x.leaf.Name], t.s.Name)
					}
					for _, c := range x.cols {
						d := dirNode(xe, c.dir)
						var v string
						var set bool
						var vs []string
						if d != nil {
							v, set = d.Leaves[c.leaf.Name]
							vs = d.LeafLists[c.leaf.Name]
						}
						switch c.kind {
						case plain:
							row[c.column] = columnValue(c, v, set)
						case leafList:
							if vs == nil {
								vs = []string{}
							}
							b, _ := json.Marshal(vs)
							row[c.column] = string(b)
						case ref:
							if !set || (c.nullValue != "" && v == c.nullValue) {
								row[c.column] = nil
								continue
							}
							r := tree.Referenced(d, c.leaf, v)
							if r == nil {
								return fmt.Errorf("%s: %q doesn't name a %s", pathKey(m.root, xe)+"/"+c.leaf.Name, v, c.target.s.Name)
							}
							row[c.column] = idx[r]
						}
					}
					for _, j := range x.jsons {
						row[j.column] = jsonColumn(dirNode(xe, j.dir), j)
					}
					return nil
				})
			}
			if err := each(tree.Root); err != nil {
				return nil, nil, err
			}
		}
	}
	// The columns a row takes from the rows above it (px:inherit), in
	// order: those above have theirs.
	for _, e := range entries {
		for _, col := range e.t.inherit {
			for p := e.n.Parent; p != nil; p = p.Parent {
				if r := rowOf[p]; r != nil {
					if v, ok := r[col]; ok {
						e.row[col] = v
						break
					}
				}
			}
		}
		out[e.t.name] = append(out[e.t.name], e.row)
	}
	return out, idx, nil
}

// eachOf calls fn for every entry of the list s in the tree below n.
func (m *Mapping) eachOf(n *datastore.Node, s *schema.Node, fn func(*datastore.Node) error) error {
	for _, c := range n.S.Children {
		if c.State {
			continue
		}
		switch {
		case c == s:
			for _, e := range n.Lists[c.Name] {
				if err := fn(e); err != nil {
					return err
				}
			}
		case c.Kind == schema.Container:
			if x := n.Containers[c.Name]; x != nil {
				if err := m.eachOf(x, s, fn); err != nil {
					return err
				}
			}
		case c.Kind == schema.List:
			for _, e := range n.Lists[c.Name] {
				if err := m.eachOf(e, s, fn); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Tables are the tables (lists of rows) the tree maps onto.
func (m *Mapping) Tables() []string {
	out := make([]string, len(m.tables))
	for i, t := range m.tables {
		out[i] = t.name
	}
	return out
}

// TableOf is the table of a list (or singleton container), "" for none.
func (m *Mapping) TableOf(s *schema.Node) string {
	if t := m.byList[s]; t != nil {
		return t.name
	}
	return ""
}

// Columns are the columns of the table's rows: its id, its parent's and
// position's, and those of its leaves and JSON lists; of every list that
// maps onto it (a virtual firewall's DNS templates and the firewall's).
func (m *Mapping) Columns(tbl string) []string {
	var out []string
	add := func(c string) {
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	for _, t := range m.tables {
		if t.name != tbl {
			continue
		}
		add("id")
		if t.parentCol != "" {
			add(t.parentCol)
		}
		if t.position != "" {
			add(t.position)
		}
		for _, c := range t.cols {
			add(c.column)
		}
		for _, j := range t.jsons {
			add(j.column)
		}
		for _, k := range slices.Sorted(maps.Keys(t.fixed)) {
			add(k)
		}
		for _, k := range t.inherit {
			add(k)
		}
		for _, k := range slices.Sorted(maps.Keys(t.fromParent)) {
			add(k)
		}
		for _, k := range slices.Sorted(maps.Keys(t.fromParentRef)) {
			add(k)
		}
		for _, x := range t.extras {
			for _, c := range x.cols {
				add(c.column)
			}
			for _, j := range x.jsons {
				add(j.column)
			}
		}
	}
	return out
}
