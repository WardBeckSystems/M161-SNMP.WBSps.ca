/*! Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca). */
/**
 * The face of SNMP (Simple Network Management Protocol): a tab of the Discovery bay.
 *
 * Why: the user asked for it (user, 2026-12-12: "a SNMP module … a receiver that runs as a plugin to the tap. it
 * can take a link, and name and password and read all the items in the tree. there should be a click button that
 * enables the re-transmission of the MIB (Management Information Base) … everytime a mib is added a new module shows up", "a mib transmitter that is
 * sending the data tree of the whole IS-12 control protocol and tally status"). The TAP does the work (GET / POST
 * /api/snmp, this repository's rust/), and only where the user chose SNMP at install. This file draws the modules and sends
 * the clicks. Each module has the model number M161 (the UDP (User Datagram Protocol) port of SNMP); the text at its foot tells them apart.
 *
 *   SNMP       TRANSMIT: the TAP's agent (UDP 161, v1 / v2c, read only). It serves the IS-12 tree, the IS-07 tallies
 *              and the re-transmitted MIBs. TREE shows what it sends. MIB saves WBS-TAP-MIB. Below: the form to add a
 *              MIB (a link, a name, a password: no password = v2c with the name as the community, else SNMPv3).
 *   one module for each MIB: its name, link, security and objects. WALK (read it all again), ×. Its whole tree is
 *              below, scrolled, 400 rows at a time. Shown here only: the agent never sends another device's MIB on.
 */

import { ShownTimer } from '../../src/modules/visible-loop';
import { registerApiHover, type ApiTarget } from '../../src/app/api-hover';
import { tapBase } from '../../src/core/tap-base';
import { ask } from '../../src/app/ask';

/** The address of the Tap. Why: the Tap runs SNMP and its API (Application Programming Interface). */
const DAEMON = tapBase();
/** The poll period, in milliseconds. Why: a walk's progress must move, but the poll must not load the Tap. */
const POLL_MILLISECONDS = 2000;
/** The rows read in one page of a tree. Why: a tree can have 100 000 rows; the face reads them as the user scrolls. */
const PAGE = 400;

/** Escapes text for HTML (HyperText Markup Language). Why: names, links and values come from the network and go into innerHTML. */
const escapeHtml = (text: unknown) =>
  String(text ?? '').replace(/[&<>"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[character]!));

/** One row of a tree (GET /api/snmp?tree=). */
interface Row { oid: string; name: string | null; type: string; value: string }
/** The rows of one tree read so far, the OID (Object Identifier) of the next page and the walk time (`at`) they came from. */
interface Tree { rows: Row[]; next: string | null; total: number; at: number; loading: boolean }

/** The view of the SNMP tab. Why: src/views/discovery-view.ts mounts it (rack page "SNMP"). */
export class SnmpView {
  private reply: any = null;
  private online: boolean | null = null;
  private key = '';
  /** Each tree shown (a source's id, or "tap") and its rows read so far. */
  private trees = new Map<string, Tree>();
  private showTap = false;

  constructor(private root: HTMLElement) {}

  /** Draws the SNMP module and the form, connects the clicks, the scroll and the API hover, and starts the poll. */
  build(): this {
    this.root.innerHTML = `
      <section class="dv-m498 snmp-tools" data-rack-break="page" data-rack-group="SNMP" aria-label="SNMP">
        <div class="dv-m498-top"><span>WBS</span><i class="dv-screw"></i><span>M161</span></div><div class="wbs-mod-does">SNMP AGENT</div>
        <div class="snmp-keys">
          <button type="button" class="wbs-key dv-key" data-snmp="transmit" title="The TAP's agent: the IS-12 tree, the IS-07 tallies and the re-transmitted MIBs">TRANSMIT</button>
          <button type="button" class="wbs-key dv-key" data-snmp-act="tap" title="What the agent sends, as a tree">TREE</button>
          <a class="wbs-key dv-key snmp-mib" href="${DAEMON}/api/snmp/mib" download="WBS-TAP-MIB.txt" title="The agent's MIB module (WBS-TAP-MIB)">MIB</a>
        </div>
        <div class="snmp-mode" data-snmp-mode></div>
        <form class="dv-add snmp-add" data-snmp-add autocomplete="off">
          <input class="snmp-in" name="link" spellcheck="false" placeholder="snmp://host:161" aria-label="The agent's link">
          <input class="snmp-in" name="name" spellcheck="false" placeholder="community / v3 user" aria-label="Community, or the SNMPv3 user">
          <input class="snmp-in" name="password" type="password" placeholder="password (v3; none = v2c)" aria-label="SNMPv3 password">
          <div class="dv-add-row"><button type="submit" class="wbs-key dv-btn">Add</button></div>
          <div class="snmp-msg" data-snmp-msg></div>
        </form>
        <i class="dv-screw dv-screw-bottom"></i>
      </section>
      <div class="dv-rack snmp-rack" data-snmp-list></div>`;
    this.root.addEventListener('click', (clickEvent) => this.click(clickEvent));
    this.root.querySelector('[data-snmp-add]')!.addEventListener('submit', (submitEvent) => { submitEvent.preventDefault(); this.add(submitEvent.target as HTMLFormElement); });
    this.root.addEventListener('scroll', (scrollEvent) => this.scrolled(scrollEvent), true);
    registerApiHover((element) => this.apiOf(element));
    // Poll while a module of it shows. The bay is display: contents in the Rack, so it has no box to watch.
    const timer = new ShownTimer(POLL_MILLISECONDS, () => this.poll());
    timer.watch(this.root.querySelector('.snmp-tools')!);
    return this;
  }

  /** Reads GET /api/snmp. With no reply, it shows NO TAP. Why: the modules follow the Tap's state. */
  private poll(): void {
    fetch(`${DAEMON}/api/snmp`, { cache: 'no-store' })
      .then((response) => (response.ok ? response.json() : Promise.reject(response.status)))
      .then((reply) => { this.online = true; this.reply = reply; this.render(); })
      .catch(() => { this.online = false; this.reply = null; this.render(); });
  }

  /** Sends a POST /api/snmp and draws the reply. Why: each key and the form change the Tap's state. */
  private post(body: unknown): Promise<any> {
    return fetch(`${DAEMON}/api/snmp`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then((response) => response.json())
      .then((reply) => {
        if (reply?.sources) { this.reply = reply; this.key = ''; this.render(); }
        return reply;
      });
  }

  /** Sends the form as a new MIB and shows the error, if any. Why: the user adds a MIB with a link, a name and a password. */
  private add(form: HTMLFormElement): void {
    const field = (name: string) => (form.elements.namedItem(name) as HTMLInputElement).value.trim();
    const message = this.root.querySelector<HTMLElement>('[data-snmp-msg]')!;
    if (!field('link')) { message.textContent = 'A link first'; return; }
    this.post({ add: { link: field('link'), name: field('name'), password: (form.elements.namedItem('password') as HTMLInputElement).value } }).then((reply) => {
      message.textContent = reply?.error ?? '';
      message.classList.toggle('dv-err', !!reply?.error);
      if (!reply?.error) form.reset();
    });
  }

  /** Reads the next page of a tree (from where it ended), or again from the top. Why: a tree is read page by page. */
  private load(id: string, again = false): void {
    const tree = this.trees.get(id);
    if (tree?.loading || (tree && !again && !tree.next)) return;
    const from = again || !tree ? '' : `&from=${encodeURIComponent(tree.next!)}`;
    const current: Tree = again || !tree ? { rows: [], next: null, total: 0, at: 0, loading: true } : { ...tree, loading: true };
    this.trees.set(id, current);
    fetch(`${DAEMON}/api/snmp?tree=${encodeURIComponent(id)}&limit=${PAGE}${from}`, { cache: 'no-store' })
      .then((response) => response.json())
      .then((page) => {
        this.trees.set(id, { rows: [...current.rows, ...(page.rows ?? [])], next: page.next ?? null, total: page.total ?? 0, at: current.at, loading: false });
        this.paintTree(id);
      })
      .catch(() => { current.loading = false; });
  }

  /** Reads the next page when a tree is scrolled near its end. Why: the user scrolls to see more of a tree. */
  private scrolled(scrollEvent: Event): void {
    const box = (scrollEvent.target as HTMLElement).closest?.<HTMLElement>('[data-snmp-tree]');
    if (box && box.scrollTop + box.clientHeight > box.scrollHeight - 60) this.load(box.dataset.snmpTree!);
  }

  /** Does the click on TRANSMIT, TREE, WALK or ×. Why: the keys of the modules. */
  private click(clickEvent: Event): void {
    const target = clickEvent.target as HTMLElement;
    const snmpKey = target.closest<HTMLElement>('[data-snmp]')?.dataset.snmp;
    if (snmpKey === 'transmit' && this.reply) { this.post({ transmit: !this.reply.transmit?.on }); return; }
    const act = target.closest<HTMLElement>('[data-snmp-act]')?.dataset.snmpAct;
    if (act === 'tap') { this.showTap = !this.showTap; if (this.showTap) this.load('tap', true); this.key = ''; this.render(); return; }
    const sourceId = target.closest<HTMLElement>('[data-snmp-src]')?.dataset.snmpSrc;
    if (!sourceId || !act) return;
    const source = (this.reply?.sources ?? []).find((candidate: any) => String(candidate.id) === sourceId);
    if (act === 'walk') { this.post({ walk: +sourceId }); this.trees.delete(sourceId); }
    else if (act === 'remove') void ask(`Forget ${source?.name ?? 'this MIB'}?`, 'FORGET').then((yes) => { if (yes) { this.post({ remove: +sourceId }); this.trees.delete(sourceId); } });
  }

  /** Gives the HTML of one tree module. Why: each MIB and the TREE of the transmitter use the same module. */
  private module(id: string, does: string, head: string, keys: string, live: boolean): string {
    return `<section class="dv-m498 snmp-mib-mod${live ? ' snmp-live' : ''}" data-rack-units="2" style="--rack-units:2" data-snmp-src="${escapeHtml(id)}" aria-label="${escapeHtml(does)}">
      <div class="dv-m498-top"><span>WBS</span><i class="dv-screw"></i><span>M161</span></div><div class="wbs-mod-does">${escapeHtml(does)}</div>
      <div class="snmp-head">${head}</div>${keys}
      <div class="snmp-tree" data-snmp-tree="${escapeHtml(id)}"></div>
      <i class="dv-screw dv-screw-bottom"></i>
    </section>`;
  }

  /** Draws the state of the transmitter and the modules, only when their state changed. Why: a redraw resets the scroll. */
  private render(): void {
    const mode = this.root.querySelector<HTMLElement>('[data-snmp-mode]')!;
    const list = this.root.querySelector<HTMLElement>('[data-snmp-list]')!;
    const form = this.root.querySelector<HTMLElement>('[data-snmp-add]')!;
    if (this.online === false || this.reply?.installed === false) {
      mode.textContent = this.online === false ? 'NO TAP' : 'NOT INSTALLED';
      mode.title = this.reply?.hint ?? '';
      form.hidden = this.online !== false;
      list.innerHTML = '';
      this.key = '';
      return;
    }
    const reply = this.reply;
    if (!reply) return;
    form.hidden = false;
    const transmit = reply.transmit ?? {}, sources: any[] = reply.sources ?? [];
    const key = JSON.stringify([transmit.on, transmit.serving, transmit.port, transmit.requests > 0, this.showTap,
      sources.map((source) => [source.id, source.name, source.state, source.objects, source.retransmit, source.security, source.error, source.at])]);
    if (key === this.key) return;
    this.key = key;
    const transmitButton = this.root.querySelector<HTMLElement>('[data-snmp="transmit"]')!;
    transmitButton.classList.toggle('dv-on', !!transmit.on);
    transmitButton.setAttribute('aria-pressed', String(!!transmit.on));
    this.root.querySelector('[data-snmp-act="tap"]')!.classList.toggle('dv-on', this.showTap);
    this.root.querySelector('[data-snmp-act="tap"]')!.setAttribute('aria-pressed', String(this.showTap));
    mode.textContent = !transmit.on ? 'OFF' : !transmit.announce ? 'PROFILE: NOT SERVED' : !transmit.port ? 'PORT TAKEN' : `UDP ${transmit.port} · ${transmit.community}`;
    mode.title = `root ${transmit.root} · ${transmit.requests} requests answered · ${transmit.refused} refused`;

    const KEY = (act: string, label: string, on: boolean, title: string) =>
      `<button type="button" class="wbs-key dv-key${on ? ' dv-on' : ''}" data-snmp-act="${act}" aria-pressed="${on}" title="${escapeHtml(title)}">${label}</button>`;
    const modules = sources.map((source) => {
      const walkState = source.state === 'walking' ? `WALKING · ${source.progress}` : source.state === 'ok' ? `${source.objects} OBJECTS` : source.state === 'error' ? 'ERROR' : 'WAITING';
      const head = `<div class="snmp-link" title="${escapeHtml(source.link)}">${escapeHtml(source.link)}</div>
        <div class="snmp-sub">${escapeHtml(source.security || (source.has_password ? 'v3' : 'v2c'))} · ${escapeHtml(source.user || 'public')} · ${escapeHtml(walkState)}</div>
        ${source.error ? `<div class="dv-err snmp-error">${escapeHtml(source.error)}</div>` : ''}`;
      const keys = `<div class="snmp-keys snmp-row">
        ${KEY('walk', 'WALK', source.state === 'walking', 'Read the whole tree again')}
        <button type="button" class="dv-x" data-snmp-act="remove" aria-label="Forget ${escapeHtml(source.name)}">×</button></div>`;
      return this.module(String(source.id), source.name, head, keys, source.state === 'ok');
    });
    if (this.showTap) {
      modules.unshift(this.module('tap', 'SNMP TRANSMITTED', `<div class="snmp-sub">${escapeHtml(transmit.root)} · IS-12 · IS-07 · MIB-II</div>`, '', !!transmit.serving));
    }
    list.innerHTML = modules.join('');
    // Read each tree when it shows for the first time or after a walk. Else, draw it again from the rows read.
    for (const source of sources) {
      const id = String(source.id), tree = this.trees.get(id);
      if (source.state === 'ok' && (!tree || tree.at !== source.at)) { this.load(id, true); this.trees.get(id)!.at = source.at; }
      else this.paintTree(id, source.state);
    }
    if (this.showTap) this.paintTree('tap');
  }

  /**
   * Draws the rows of a tree on its module. `state` is the state of the walk: a failed walk shows "Nothing read", a
   * walk under way shows "Walking…". Why: the user sees the whole tree, and the scroll position stays.
   */
  private paintTree(id: string, state = 'ok'): void {
    const box = this.root.querySelector<HTMLElement>(`[data-snmp-tree="${CSS.escape(id)}"]`);
    const tree = this.trees.get(id);
    if (!box) return;
    if (!tree?.rows.length && state === 'error') { box.innerHTML = '<div class="snmp-hint">Nothing read</div>'; return; }
    if (!tree || (!tree.rows.length && tree.loading) || !tree.rows.length) { box.innerHTML = `<div class="snmp-hint">${state === 'walking' ? 'Walking…' : 'Reading…'}</div>`; return; }
    const top = box.scrollTop;
    box.innerHTML = tree.rows.map((row) => `<div class="snmp-r" title="${escapeHtml(`${row.oid} · ${row.type}`)}"><span class="snmp-o">${escapeHtml(row.name ?? row.oid)}</span><span class="snmp-v">${escapeHtml(row.value)}</span></div>`).join('')
      + (tree.next ? `<div class="snmp-hint">${tree.rows.length} of ${tree.total} · scroll for more</div>` : '');
    box.scrollTop = top;
  }

  /** Gives the API of a control, for the card that a resting pointer opens. Why: the API hover shows the POST of each key. */
  private apiOf(element: Element): ApiTarget | null {
    if (!this.root.contains(element)) return null;
    const control = element as HTMLElement, data = control.dataset;
    const module = 'SNMP';
    const does = "Walks SNMP agents' whole MIBs, and transmits the TAP's IS-12 tree, IS-07 tallies and the MIBs picked";
    if (data.snmp === 'transmit') {
      const on = !!this.reply?.transmit?.on;
      return { module, does, control: 'TRANSMIT', value: on ? 'on' : 'off', range: 'true | false', method: 'POST', path: '/api/snmp', body: { transmit: !on }, read: '/api/snmp → transmit.on' };
    }
    const sourceId = control.closest<HTMLElement>('[data-snmp-src]')?.dataset.snmpSrc;
    const source = (this.reply?.sources ?? []).find((candidate: any) => String(candidate.id) === sourceId);
    if (source && data.snmpAct === 'walk') return { module, does, control: `WALK ${source.name}`, value: source.state, method: 'POST', path: '/api/snmp', body: { walk: source.id }, read: `/api/snmp?tree=${source.id}` };
    return null;
  }
}
