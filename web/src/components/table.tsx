import clsx from 'clsx';
import { useLayoutEffect, useRef, type TableHTMLAttributes } from 'react';
import { useI18n } from '../i18n';

/**
 * Data table whose column edges drag to resize. Widths are remembered per `id`
 * (and per column count, since some columns appear only for some users), a
 * double-click on any edge returns to the default layout, and a focused edge
 * moves with the arrow keys (Shift for bigger steps, Home to reset).
 *
 * Pages keep writing plain <thead>/<tbody>; the handles and the <colgroup>
 * that holds the widths are added to the DOM here, outside React's children,
 * so a column that appears or disappears is picked up on the next render.
 */
export function Table({ id, className, children, ...rest }: { id: string } & Omit<TableHTMLAttributes<HTMLTableElement>, 'id' | 'style'>) {
  const ref = useRef<HTMLTableElement>(null);
  const { t } = useI18n();
  const resizeLabel = t('table.resize');
  const resizeHint = t('table.resizeHint');

  // every render: the header may have gained or lost columns, or changed language
  useLayoutEffect(() => {
    if (ref.current) sync(ref.current, resizeLabel, resizeHint);
  });

  return (
    <table ref={ref} className={clsx('table', className)} data-cols={id} {...rest}>
      {children}
    </table>
  );
}

const MIN_COL = 48;
const STORE = 'keynest.columns.';

const headCells = (table: HTMLTableElement) => Array.from(table.tHead?.rows[0]?.cells ?? []);
const storeKey = (table: HTMLTableElement, n: number) => `${STORE}${table.dataset.cols}.${n}`;

function load(key: string): number[] | null {
  try {
    const v = JSON.parse(localStorage.getItem(key) ?? 'null') as unknown;
    return Array.isArray(v) && v.every((x) => typeof x === 'number') ? v : null;
  } catch {
    return null;
  }
}

function save(key: string, widths: number[] | null) {
  try {
    if (widths) localStorage.setItem(key, JSON.stringify(widths));
    else localStorage.removeItem(key);
  } catch {
    /* storage full or unavailable: widths last until the next render */
  }
}

/** Puts the stored widths (or the default layout) on the table and a handle on every titled column. */
function sync(table: HTMLTableElement, label: string, hint: string) {
  const ths = headCells(table);
  if (table.dataset.dragging !== 'true') {
    const widths = load(storeKey(table, ths.length));
    if (widths && widths.length === ths.length) apply(table, widths);
    else clear(table);
  }
  for (const th of ths) {
    let handle = th.querySelector<HTMLElement>(':scope > .col-rz');
    // columns without a title (checkboxes, row actions) keep their size
    const titled = (th.textContent ?? '').trim() !== '';
    if (!titled) {
      handle?.remove();
      continue;
    }
    if (!handle) {
      handle = document.createElement('span');
      handle.className = 'col-rz';
      handle.setAttribute('role', 'separator');
      handle.setAttribute('aria-orientation', 'vertical');
      handle.tabIndex = 0;
      handle.addEventListener('pointerdown', startDrag);
      handle.addEventListener('keydown', onKey);
      handle.addEventListener('dblclick', reset);
      handle.addEventListener('click', (e) => e.stopPropagation());
      th.appendChild(handle);
    }
    const name = th.textContent?.trim() ?? '';
    // the handle's label must not leak into the column header's own name
    th.setAttribute('aria-label', name);
    handle.setAttribute('aria-label', label.replace('{col}', name));
    handle.title = hint;
  }
}

/** Fixed layout with one <col> width per column; the last column takes any slack. */
function apply(table: HTMLTableElement, widths: number[]) {
  let group = table.querySelector<HTMLTableColElement>(':scope > colgroup.col-widths');
  if (!group || group.children.length !== widths.length) {
    group?.remove();
    group = document.createElement('colgroup');
    group.className = 'col-widths';
    for (let i = 0; i < widths.length; i++) group.appendChild(document.createElement('col'));
    table.insertBefore(group, table.firstChild);
  }
  const cols = Array.from(group.children) as HTMLTableColElement[];
  widths.forEach((w, i) => {
    cols[i]!.style.width = i === widths.length - 1 ? '' : `${w}px`;
  });
  table.classList.add('sized');
  table.style.width = `max(100%, ${widths.reduce((a, w) => a + w, 0)}px)`;
}

function clear(table: HTMLTableElement) {
  table.querySelector(':scope > colgroup.col-widths')?.remove();
  table.classList.remove('sized');
  table.style.width = '';
}

/** Rendered widths of all columns, sized or not. */
function measure(ths: HTMLTableCellElement[]) {
  return ths.map((th) => Math.max(MIN_COL, Math.round(th.getBoundingClientRect().width)));
}

function context(handle: HTMLElement) {
  const th = handle.parentElement as HTMLTableCellElement;
  const table = th.closest('table')!;
  const ths = headCells(table);
  return { table, ths, i: ths.indexOf(th), key: storeKey(table, ths.length) };
}

function startDrag(e: PointerEvent) {
  if (e.button !== 0) return;
  e.preventDefault();
  e.stopPropagation();
  const handle = e.currentTarget as HTMLElement;
  const { table, ths, i, key } = context(handle);
  const base = measure(ths);
  const startX = e.clientX;
  let widths = base;
  table.dataset.dragging = 'true';
  handle.classList.add('dragging');
  document.body.classList.add('col-resizing');
  apply(table, base);
  const move = (ev: PointerEvent) => {
    widths = base.map((w, j) => (j === i ? Math.max(MIN_COL, Math.round(w + ev.clientX - startX)) : w));
    apply(table, widths);
  };
  const up = () => {
    window.removeEventListener('pointermove', move);
    window.removeEventListener('pointerup', up);
    window.removeEventListener('pointercancel', up);
    delete table.dataset.dragging;
    handle.classList.remove('dragging');
    document.body.classList.remove('col-resizing');
    save(key, widths);
  };
  window.addEventListener('pointermove', move);
  window.addEventListener('pointerup', up);
  window.addEventListener('pointercancel', up);
}

function onKey(e: KeyboardEvent) {
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight' && e.key !== 'Home') return;
  e.preventDefault();
  e.stopPropagation();
  if (e.key === 'Home') return reset(e);
  const { table, ths, i, key } = context(e.currentTarget as HTMLElement);
  const step = (e.shiftKey ? 64 : 16) * (e.key === 'ArrowRight' ? 1 : -1);
  const widths = measure(ths).map((w, j) => (j === i ? Math.max(MIN_COL, w + step) : w));
  apply(table, widths);
  save(key, widths);
}

function reset(e: Event) {
  e.stopPropagation();
  const { table, key } = context(e.currentTarget as HTMLElement);
  save(key, null);
  clear(table);
}
