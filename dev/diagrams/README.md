<!--
SPDX-FileCopyrightText: 2026 The Portitor contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Diagram sketches

Rough drawings in draw.io: what is connected to what, the NIC names near each
end of a line, the network's name in its middle. They are kept here as the
sketch a drawing was made from; the drawing itself is a D2 file next to the
document that shows it (`docs/<name>.d2`), rendered to `docs/<name>.svg`, and
later changes are made there.

- A new drawing: sketch it here, then write the `.d2` from it (the layout as a
  grid, the styles of the existing `.d2` files).
- A large change: change the sketch and write the `.d2` again; small fixes made
  in the `.d2` since then are lost, so carry them over.
- Render with `d2 --pad 40 docs/<name>.d2 docs/<name>.svg` (the command is in
  each `.d2` file's header); `d2 --watch` shows it in a browser while you edit.

| Sketch | Drawing |
|---|---|
| `portitor-ha.drawio` | none yet (the lab's cluster, `dev/design-ha-cluster.md`) |
| `portitor-ha-production.drawio`, page Physical | `docs/portitor-ha-production.d2` |
| `portitor-ha-production.drawio`, page Virtual | none yet |
