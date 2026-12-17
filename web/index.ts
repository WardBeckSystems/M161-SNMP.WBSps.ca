/*! Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca). */
/**
 * The face of SNMP: a tab of the Discovery bay.
 *
 * Why: the user asked for it (user, 2026-12-12: "a SNMP module … a receiver that runs as a plugin to the tap. it
 * can take a link, and name and password and read all the items in the tree. there should be a click button that
 * enables the re-transmission of the MIB … everytime a mib is added a new module shows up", "a mib transmitter that is
 * sending the data tree of the whole IS-12 control protocol and tally status"). The TAP does the work (GET / POST
 * /api/snmp, this repo's rust/), and only where the user chose SNMP at install. This file draws the modules and sends
 * the clicks. Each module has the model number M161 (the UDP port of SNMP); the text at its foot tells them apart.
 *
 *   SNMP       TRANSMIT: the TAP's agent (UDP 161, v1 / v2c, read only). It serves the IS-12 tree, the IS-07 tallies
 *              and the re-transmitted MIBs. TREE shows what it sends. MIB saves WBS-TAP-MIB. Below: the form to add a
 *              MIB (a link, a name, a password: no password = v2c with the name as the community, else SNMPv3).
 *   one module for each MIB: its name, link, security and objects. RETRANSMIT (lit while its tree is in the
 *              transmitter), WALK (read it all again), ×. Its whole tree is below, scrolled, 400 rows at a time.
 */

import { ShownTimer } from '../../src/modules/visible-loop';
import { registerApiHover, type ApiTarget } from '../../src/app/api-hover';
import { tapBase } from '../../src/core/tap-base';

/** The address of the Tap. Why: the Tap runs SNMP and its API. */
const DAEMON = tapBase();
/** The poll period, in ms. Why: a walk's progress must move, but the poll must not load the Tap. */
const POLL_MS = 2000;
/** The rows read in one page of a tree. Why: a tree can have 100 000 rows; the face reads them as the user scrolls. */
const PAGE = 400;

/** Escapes text for HTML. Why: names, links and values come from the network and go into innerHTML. */
const esc = (v: unknown) =>
  String(v ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]!));

/** One row of a tree (GET /api/snmp?tree=). */
interface Row { oid: string; name: string | null; type: string; value: string }
/** The rows of one tree read so far, the OID of the next page and the walk time (`at`) they came from. */
interface Tree { rows: Row[]; next: string | null; total: number; at: number; loading: boolean }

/** The view of the SNMP tab. Why: src/views/discovery-view.ts mounts it (rack page "SNMP"). */
export class SnmpView {
  private d: any = null;
  private online: boolean | null = null;
  private key = '';
  /** Each tree shown (a source's id, or "tap") and its rows read so far. */
  private trees = new Map<string, Tree>();
  private showTap = false;

  constructor(private el: HTMLElement) {}

  /** Draws the SNMP module and the form, connects the clicks, the scroll and the API hover, and starts the poll. */
  build(): this {
    this.el.innerHTML = `
      <section class="dv-m498 snmp-tools" data-rack-break="page" data-rack-group="SNMP" aria-label="SNMP">
        <div class="dv-m498-top"><span>WBS</span><i class="dv-screw"></i><span>M161</span></div><div class="wbs-mod-does">SNMP AGENT</div>
        <div class="snmp-keys">
          <button type="button" class="dv-key" data-snmp="transmit" title="The TAP's agent: the IS-12 tree, the IS-07 tallies and the re-transmitted MIBs">TRANSMIT</button>
          <button type="button" class="dv-key" data-snmp-act="tap" title="What the agent sends, as a tree">TREE</button>
          <a class="dv-key snmp-mib" href="${DAEMON}/api/snmp/mib" download="WBS-TAP-MIB.txt" title="The agent's MIB module (WBS-TAP-MIB)">MIB</a>
        </div>
        <div class="snmp-mode" data-snmp-mode></div>
        <form class="dv-add snmp-add" data-snmp-add autocomplete="off">
          <input class="snmp-in" name="link" spellcheck="false" placeholder="snmp://host:161" aria-label="The agent's link">
          <input class="snmp-in" name="name" spellcheck="false" placeholder="name (community or v3 user)" aria-label="Community, or the SNMPv3 user">
          <input class="snmp-in" name="password" type="password" placeholder="password (v3; none = v2c)" aria-label="SNMPv3 password">
          <div class="dv-add-row"><button type="submit" class="dv-btn">Add</button></div>
          <div class="snmp-msg" data-snmp-msg></div>
        </form>
        <i class="dv-screw dv-screw-bottom"></i>
      </section>
      <div class="dv-rack snmp-rack" data-snmp-list></div>`;
    this.el.addEventListener('click', (e) => this.click(e));
    this.el.querySelector('[data-snmp-add]')!.addEventListener('submit', (e) => { e.preventDefault(); this.add(e.target as HTMLFormElement); });
    this.el.addEventListener('scroll', (e) => this.scrolled(e), true);
    registerApiHover((el) => this.apiOf(el));
    // Poll while a module of it shows. The bay is display: contents in the Rack, so it has no box to watch.
    const timer = new ShownTimer(POLL_MS, () => this.poll());
    timer.watch(this.el.querySelector('.snmp-tools')!);
    return this;
  }

  /** Reads GET /api/snmp. With no reply, it shows NO TAP. Why: the modules follow the Tap's state. */
  private poll(): void {
    fetch(`${DAEMON}/api/snmp`, { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((d) => { this.online = true; this.d = d; this.render(); })
      .catch(() => { this.online = false; this.d = null; this.render(); });
  }

  /** Sends a POST /api/snmp and draws the reply. Why: each key and the form change the Tap's state. */
  private post(body: unknown): Promise<any> {
    return fetch(`${DAEMON}/api/snmp`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then((r) => r.json())
      .then((d) => {
        if (d?.sources) { this.d = d; this.key = ''; this.render(); }
        return d;
      });
  }

  /** Sends the form as a new MIB and shows the error, if any. Why: the user adds a MIB with a link, a name and a password. */
  private add(f: HTMLFormElement): void {
    const v = (n: string) => (f.elements.namedItem(n) as HTMLInputElement).value.trim();
    const msg = this.el.querySelector<HTMLElement>('[data-snmp-msg]')!;
    if (!v('link')) { msg.textContent = 'A link first'; return; }
    this.post({ add: { link: v('link'), name: v('name'), password: (f.elements.namedItem('password') as HTMLInputElement).value } }).then((d) => {
      msg.textContent = d?.error ?? '';
      msg.classList.toggle('dv-err', !!d?.error);
      if (!d?.error) f.reset();
    });
  }

  /** Reads the next page of a tree (from where it ended), or again from the top. Why: a tree is read page by page. */
  private load(id: string, again = false): void {
    const t = this.trees.get(id);
    if (t?.loading || (t && !again && !t.next)) return;
    const from = again || !t ? '' : `&from=${encodeURIComponent(t.next!)}`;
    const cur: Tree = again || !t ? { rows: [], next: null, total: 0, at: 0, loading: true } : { ...t, loading: true };
    this.trees.set(id, cur);
    fetch(`${DAEMON}/api/snmp?tree=${encodeURIComponent(id)}&limit=${PAGE}${from}`, { cache: 'no-store' })
      .then((r) => r.json())
      .then((d) => {
        this.trees.set(id, { rows: [...cur.rows, ...(d.rows ?? [])], next: d.next ?? null, total: d.total ?? 0, at: cur.at, loading: false });
        this.paintTree(id);
      })
      .catch(() => { cur.loading = false; });
  }

  /** Reads the next page when a tree is scrolled near its end. Why: the user scrolls to see more of a tree. */
  private scrolled(e: Event): void {
    const box = (e.target as HTMLElement).closest?.<HTMLElement>('[data-snmp-tree]');
    if (box && box.scrollTop + box.clientHeight > box.scrollHeight - 60) this.load(box.dataset.snmpTree!);
  }

  /** Does the click on TRANSMIT, TREE, RETRANSMIT, WALK or ×. Why: the keys of the modules. */
  private click(e: Event): void {
    const t = e.target as HTMLElement;
    const k = t.closest<HTMLElement>('[data-snmp]')?.dataset.snmp;
    if (k === 'transmit' && this.d) { this.post({ transmit: !this.d.transmit?.on }); return; }
    const act = t.closest<HTMLElement>('[data-snmp-act]')?.dataset.snmpAct;
    if (act === 'tap') { this.showTap = !this.showTap; if (this.showTap) this.load('tap', true); this.key = ''; this.render(); return; }
    const src = t.closest<HTMLElement>('[data-snmp-src]')?.dataset.snmpSrc;
    if (!src || !act) return;
    const s = (this.d?.sources ?? []).find((x: any) => String(x.id) === src);
    if (act === 'retransmit' && s) this.post({ retransmit: { id: s.id, on: !s.retransmit } });
    else if (act === 'walk') { this.post({ walk: +src }); this.trees.delete(src); }
    else if (act === 'remove' && confirm(`Forget ${s?.name ?? 'this MIB'}?`)) { this.post({ remove: +src }); this.trees.delete(src); }
  }

  /** Gives the HTML of one tree module. Why: each MIB and the TREE of the transmitter use the same module. */
  private module(id: string, does: string, head: string, keys: string, live: boolean): string {
    return `<section class="dv-m498 snmp-mib-mod${live ? ' snmp-live' : ''}" data-rack-units="2" style="--rack-units:2" data-snmp-src="${esc(id)}" aria-label="${esc(does)}">
      <div class="dv-m498-top"><span>WBS</span><i class="dv-screw"></i><span>M161</span></div><div class="wbs-mod-does">${esc(does)}</div>
      <div class="snmp-head">${head}</div>${keys}
      <div class="snmp-tree" data-snmp-tree="${esc(id)}"></div>
      <i class="dv-screw dv-screw-bottom"></i>
    </section>`;
  }

  /** Draws the state of the transmitter and the modules, only when their state changed. Why: a redraw resets the scroll. */
  private render(): void {
    const mode = this.el.querySelector<HTMLElement>('[data-snmp-mode]')!;
    const list = this.el.querySelector<HTMLElement>('[data-snmp-list]')!;
    const form = this.el.querySelector<HTMLElement>('[data-snmp-add]')!;
    if (this.online === false || this.d?.installed === false) {
      mode.textContent = this.online === false ? 'NO TAP' : 'NOT INSTALLED';
      mode.title = this.d?.hint ?? '';
      form.hidden = this.online !== false;
      list.innerHTML = '';
      this.key = '';
      return;
    }
    const d = this.d;
    if (!d) return;
    form.hidden = false;
    const tx = d.transmit ?? {}, sources: any[] = d.sources ?? [];
    const key = JSON.stringify([tx.on, tx.serving, tx.port, tx.requests > 0, this.showTap, sources.map((s) => [s.id, s.name, s.state, s.objects, s.retransmit, s.security, s.error, s.at])]);
    if (key === this.key) return;
    this.key = key;
    const tb = this.el.querySelector<HTMLElement>('[data-snmp="transmit"]')!;
    tb.classList.toggle('dv-on', !!tx.on);
    tb.setAttribute('aria-pressed', String(!!tx.on));
    this.el.querySelector('[data-snmp-act="tap"]')!.classList.toggle('dv-on', this.showTap);
    mode.textContent = !tx.on ? 'OFF' : !tx.announce ? 'PROFILE: NOT SERVED' : !tx.port ? 'PORT TAKEN' : `UDP ${tx.port} · ${tx.community}`;
    mode.title = `root ${tx.root} · ${tx.requests} requests answered · ${tx.refused} refused`;

    const KEY = (act: string, label: string, on: boolean, title: string) =>
      `<button type="button" class="dv-key${on ? ' dv-on' : ''}" data-snmp-act="${act}" aria-pressed="${on}" title="${esc(title)}">${label}</button>`;
    const mods = sources.map((s) => {
      const st = s.state === 'walking' ? `WALKING · ${s.progress}` : s.state === 'ok' ? `${s.objects} OBJECTS` : s.state === 'error' ? 'ERROR' : 'WAITING';
      const head = `<div class="snmp-link" title="${esc(s.link)}">${esc(s.link)}</div>
        <div class="snmp-sub">${esc(s.security || (s.has_password ? 'v3' : 'v2c'))} · ${esc(s.user || 'public')} · ${esc(st)}</div>
        ${s.error ? `<div class="dv-err snmp-error">${esc(s.error)}</div>` : ''}`;
      const keys = `<div class="snmp-keys snmp-row">
        ${KEY('retransmit', 'RETRANSMIT', !!s.retransmit, s.retransmit ? `In the transmitter under ${s.arc}: click to stop` : `Put this MIB into the transmitter, under ${s.arc}`)}
        ${KEY('walk', 'WALK', s.state === 'walking', 'Read the whole tree again')}
        <button type="button" class="dv-x" data-snmp-act="remove" aria-label="Forget ${esc(s.name)}">×</button></div>`;
      return this.module(String(s.id), s.name, head, keys, s.state === 'ok');
    });
    if (this.showTap) {
      mods.unshift(this.module('tap', 'SNMP TRANSMITTED', `<div class="snmp-sub">${esc(tx.root)} · IS-12 · IS-07 · MIB-II</div>`, '', !!tx.serving));
    }
    list.innerHTML = mods.join('');
    // Read each tree when it shows for the first time or after a walk. Else, draw it again from the rows read.
    for (const s of sources) {
      const id = String(s.id), t = this.trees.get(id);
      if (s.state === 'ok' && (!t || t.at !== s.at)) { this.load(id, true); this.trees.get(id)!.at = s.at; }
      else this.paintTree(id, s.state);
    }
    if (this.showTap) this.paintTree('tap');
  }

  /**
   * Draws the rows of a tree on its module. `state` is the state of the walk: a failed walk shows "Nothing read", a
   * walk under way shows "Walking…". Why: the user sees the whole tree, and the scroll position stays.
   */
  private paintTree(id: string, state = 'ok'): void {
    const box = this.el.querySelector<HTMLElement>(`[data-snmp-tree="${CSS.escape(id)}"]`);
    const t = this.trees.get(id);
    if (!box) return;
    if (!t?.rows.length && state === 'error') { box.innerHTML = '<div class="snmp-hint">Nothing read</div>'; return; }
    if (!t || (!t.rows.length && t.loading) || !t.rows.length) { box.innerHTML = `<div class="snmp-hint">${state === 'walking' ? 'Walking…' : 'Reading…'}</div>`; return; }
    const top = box.scrollTop;
    box.innerHTML = t.rows.map((r) => `<div class="snmp-r" title="${esc(`${r.oid} · ${r.type}`)}"><span class="snmp-o">${esc(r.name ?? r.oid)}</span><span class="snmp-v">${esc(r.value)}</span></div>`).join('')
      + (t.next ? `<div class="snmp-hint">${t.rows.length} of ${t.total} · scroll for more</div>` : '');
    box.scrollTop = top;
  }

  /** Gives the API of a control, for the card that a resting pointer opens. Why: the API hover shows the POST of each key. */
  private apiOf(el: Element): ApiTarget | null {
    if (!this.el.contains(el)) return null;
    const h = el as HTMLElement, d = h.dataset;
    const module = 'SNMP';
    const does = "Walks SNMP agents' whole MIBs, and transmits the TAP's IS-12 tree, IS-07 tallies and the MIBs picked";
    if (d.snmp === 'transmit') {
      const on = !!this.d?.transmit?.on;
      return { module, does, control: 'TRANSMIT', value: on ? 'on' : 'off', range: 'true | false', method: 'POST', path: '/api/snmp', body: { transmit: !on }, read: '/api/snmp → transmit.on' };
    }
    const src = h.closest<HTMLElement>('[data-snmp-src]')?.dataset.snmpSrc;
    const s = (this.d?.sources ?? []).find((x: any) => String(x.id) === src);
    if (s && d.snmpAct === 'retransmit') {
      return { module, does, control: `RETRANSMIT ${s.name}`, value: s.retransmit ? 'on' : 'off', range: 'true | false', method: 'POST', path: '/api/snmp', body: { retransmit: { id: s.id, on: !s.retransmit } }, read: '/api/snmp → sources[].retransmit' };
    }
    if (s && d.snmpAct === 'walk') return { module, does, control: `WALK ${s.name}`, value: s.state, method: 'POST', path: '/api/snmp', body: { walk: s.id }, read: `/api/snmp?tree=${s.id}` };
    return null;
  }
}
