// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// What DataGrid and RulesGrid share: the AG Grid modules they use, the theme
// on Nuxt UI's tokens, and each viewer's layout kept in localStorage.
import {
  CellStyleModule,
  CheckboxEditorModule,
  ClientSideRowModelModule,
  ClientSideRowModelApiModule,
  ColumnApiModule,
  ColumnAutoSizeModule,
  CustomFilterModule,
  DateFilterModule,
  LargeTextEditorModule,
  ModuleRegistry,
  NumberEditorModule,
  NumberFilterModule,
  QuickFilterModule,
  RowDragModule,
  RowStyleModule,
  ScrollApiModule,
  SelectEditorModule,
  TextEditorModule,
  TextFilterModule,
  themeQuartz,
  TooltipModule,
} from 'ag-grid-community'
import './grid.css'

// Only the modules the grids use, to keep the bundle small.
ModuleRegistry.registerModules([
  ClientSideRowModelModule,
  ClientSideRowModelApiModule,
  CellStyleModule,
  ColumnApiModule,
  ColumnAutoSizeModule,
  CustomFilterModule,
  QuickFilterModule,
  RowDragModule,
  RowStyleModule,
  ScrollApiModule,
  TextFilterModule,
  NumberFilterModule,
  DateFilterModule,
  TextEditorModule,
  LargeTextEditorModule,
  NumberEditorModule,
  SelectEditorModule,
  CheckboxEditorModule,
  TooltipModule,
])

// The theme follows Nuxt UI's tokens, so light and dark mode come with it.
export const gridTheme = themeQuartz.withParams({
  fontFamily: 'inherit',
  fontSize: 13,
  spacing: 4,
  rowHeight: 34,
  headerHeight: 36,
  headerFontSize: 12,
  headerFontWeight: 600,
  wrapperBorderRadius: 'var(--ui-radius)',
  borderRadius: 'var(--ui-radius)',
  backgroundColor: 'var(--ui-bg)',
  foregroundColor: 'var(--ui-text)',
  headerBackgroundColor: 'color-mix(in oklab, var(--ui-bg-elevated) 60%, var(--ui-bg))',
  headerTextColor: 'var(--ui-text-muted)',
  borderColor: 'var(--ui-border)',
  rowBorder: { color: 'color-mix(in oklab, var(--ui-border) 60%, transparent)' },
  rowHoverColor: 'color-mix(in oklab, var(--ui-primary) 7%, transparent)',
  selectedRowBackgroundColor: 'color-mix(in oklab, var(--ui-primary) 12%, transparent)',
  wrapperBorder: { color: 'var(--ui-border)' },
  oddRowBackgroundColor: 'var(--ui-bg)',
  accentColor: 'var(--ui-primary)',
  inputBackgroundColor: 'var(--ui-bg)',
  inputBorder: { color: 'var(--ui-border-accented)' },
  chromeBackgroundColor: 'var(--ui-bg-elevated)',
  menuBackgroundColor: 'var(--ui-bg-elevated)',
  // Lines between rows, not columns: the headers' handles still resize.
  columnBorder: false,
  headerColumnBorder: { color: 'var(--ui-border)' },
  headerColumnBorderHeight: '40%',
  cellHorizontalPadding: 8,
})

const storageKey = (key) => `portitor-grid:${key}`

// notEdit leaves out the Edit column (_edit): its width is the page's (its
// row actions), never a kept layout's, which may be from before a button.
const notEdit = (c) => c.colId !== '_edit'

// saveGridState keeps the columns' widths, order, visibility and sort and the
// filters under key.
export function saveGridState(api, key) {
  if (!key || !api) return
  try {
    localStorage.setItem(
      storageKey(key),
      JSON.stringify({
        v: 2,
        columns: api.getColumnState().filter(notEdit),
        filter: api.getFilterModel(),
      }),
    )
  } catch {
    // no storage: the layout isn't kept
  }
}

// restoreGridState applies what saveGridState kept. Filters kept before the
// filter popup (no v) were AG Grid's text filter's, and are left out.
export function restoreGridState(api, key) {
  if (!key) return
  try {
    const s = JSON.parse(localStorage.getItem(storageKey(key)) ?? 'null')
    if (s?.columns) api.applyColumnState({ state: s.columns.filter(notEdit), applyOrder: true })
    if (s?.filter && s.v === 2) api.setFilterModel(s.filter)
  } catch {
    // a broken or missing layout: the default
  }
}

// resetGridState forgets the layout and puts the grid back to its default.
export function resetGridState(api, key) {
  try {
    if (key) localStorage.removeItem(storageKey(key))
  } catch {
    // nothing kept
  }
  api?.resetColumnState()
  api?.setFilterModel(null)
}
