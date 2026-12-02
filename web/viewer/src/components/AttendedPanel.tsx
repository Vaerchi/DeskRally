/**
 * Attended (on-demand) support sessions — the console side of docs/12 §9, made simpler by docs/80.
 *
 * Start mints a one-time code + join link (`POST /attended-sessions`; the code is shown ONCE —
 * only its hash is stored). The panel then polls `GET /attended-sessions/{id}` while the user
 * redeems the code and answers the consent prompt; Connect stays disabled until the polled state
 * reaches `consented` (the SERVER refuses the ticket before consent — the button is a mirror of
 * the gate, not the gate). Connect (`POST …/connect`) hands the returned signaling envelope to
 * App's connect path, which drives the SAME WebRTC machinery as a machine-list connect. Promote
 * (`POST …/promote`) stashes an enrollment token the guest picks up to become permanent; End
 * closes the session and reaps the ephemeral machine.
 *
 * docs/80: the list shows only LIVE sessions (`?live=1`; "Show past sessions" loads the full history), the
 * session this tab started connects by itself when the person approves (D2, switchable, remembered), the group
 * defaults to the last one used (D3), and the secondary actions sit under "More options" (D4).
 *
 * All non-render logic lives in `lib/console_panels.ts` (startAttendedFlow, connectAttendedFlow,
 * canConnectAttended, shouldAutoConnect, …) where it is unit-tested DOM-less.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { groupOptions, groupPaths, pathLabelFor } from "../lib/group_tree";
import { ManagedInstallDownload } from "./ManagedInstallDownload";
import type {
  AttendedSessionRecord,
  ConnectedAttendedSession,
  ConsoleApi,
  CreatedAttendedSession,
  MachineGroup,
} from "../lib/console_api";
import {
  ATTENDED_POLL_MS,
  attendedPollDone,
  attendedStateHint,
  attendedTone,
  canConnectAttended,
  connectAttendedFlow,
  defaultSupportGroup,
  pollAttendedSession,
  promoteResultMessage,
  readSupportPrefs,
  shouldAutoConnect,
  startAttendedFlow,
  supportJoinAlert,
  writeSupportPref,
} from "../lib/console_panels";
import { alertIfAway, requestAttentionPermission } from "../lib/attention";

export interface AttendedPanelProps {
  api: ConsoleApi;
  onOpenInApp?: (sessionId: string) => boolean;
  /**
   * Hand the live session to the workspace.
   *
   * Takes the WHOLE connect response rather than spreading it into positional arguments. The signed
   * ACCESS policy it carries (present when the session's group enforces view-only) must be forwarded,
   * not dropped — an attended machine is ephemeral but NOT group-less, since redemption enrols it
   * into the invite's group, so a per-group mandate applies here exactly as it does to an ordinary
   * session. Passing one value means a field nobody destructures cannot be forgotten; `attendedHandoff`
   * does the mapping and is tested.
   */
  onConnect: (connected: ConnectedAttendedSession) => void;
}

function browserStorage(): Storage | null {
  try { return window.localStorage; } catch { return null; }
}

export function AttendedPanel({ api, onConnect, onOpenInApp }: AttendedPanelProps) {
  const epoch = useRef(0);
  const revision = useRef(0);
  const [rows, setRows] = useState<AttendedSessionRecord[]>([]);
  const [showPast, setShowPast] = useState(false);
  const [nextOffset, setNextOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [listBusy, setListBusy] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const listRequest = useRef(0);
  const [groupId, setGroupId] = useState("");
  const [groups, setGroups] = useState<MachineGroup[]>([]);
  // Path labels in tree order from the shared helper (docs/62), so equal group names never merge.
  const groupPathMap = useMemo(() => groupPaths(groups), [groups]);
  const groupPickerOptions = useMemo(() => groupOptions(groups), [groups]);
  const [loadingGroups, setLoadingGroups] = useState(true);
  const [groupError, setGroupError] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [created, setCreated] = useState<CreatedAttendedSession | null>(null);
  const [session, setSession] = useState<AttendedSessionRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [promoted, setPromoted] = useState(false);
  const [copyFeedback, setCopyFeedback] = useState<{ id: string; message: string } | null>(null);
  const copyRequest = useRef(0);
  const [error, setError] = useState<string | null>(null);
  const [autoConnect, setAutoConnect] = useState(() => readSupportPrefs(browserStorage()).autoConnect);
  // The session the auto-connect already fired for (docs/80 D2: once per session).
  const autoTriedRef = useRef<string | null>(null);
  // The id the poll loop watches; a ref so the interval closure always sees the latest.
  const watchIdRef = useRef<string | null>(null);

  const loadSessions = useCallback(async (offset = 0, past = showPast) => {
    const generation = epoch.current;
    const request = ++listRequest.current;
    setListBusy(true); setListError(null);
    try {
      if (past) {
        const page = await api.listAttendedSessions(offset);
        if (epoch.current !== generation || listRequest.current !== request) return;
        setRows(previous => offset === 0 ? page.sessions : [...previous, ...page.sessions.filter(s => !previous.some(p => p.id === s.id))]);
        setHasMore(page.has_more); setNextOffset(offset + page.sessions.length);
      } else {
        const live = await api.listLiveAttendedSessions();
        if (epoch.current !== generation || listRequest.current !== request) return;
        setRows(live); setHasMore(false); setNextOffset(live.length);
      }
    } catch {
      if (epoch.current === generation && listRequest.current === request) setListError("Could not load support sessions. Try Refresh.");
    } finally {
      if (epoch.current === generation && listRequest.current === request) setListBusy(false);
    }
  }, [api, showPast]);

  useEffect(() => {
    epoch.current++; revision.current++;
    copyRequest.current++; setCopyFeedback(null);
    setReason(""); setCreated(null); setSession(null); watchIdRef.current = null; autoTriedRef.current = null;
    setRows([]); setHasMore(false); setBusy(false); setConnecting(false); setPromoted(false); setError(null);
    setShowPast(false);
    void loadSessions(0, false);
    return () => { epoch.current++; revision.current++; copyRequest.current++; watchIdRef.current = null; };
    // loadSessions changes with showPast; an account/api change is what resets the panel.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  useEffect(() => {
    let active = true;
    setLoadingGroups(true);
    setGroups([]);
    setGroupId("");
    setGroupError(null);
    void api.listMachineGroups().then((items) => {
      if (!active) return;
      setGroups(items);
      // docs/80 D3: the last group used in this browser, else the sole group. Never an invented ID.
      setGroupId(defaultSupportGroup(items, readSupportPrefs(browserStorage()).lastGroup));
    }, () => {
      if (active) setGroupError("Could not load machine groups. Reopen this panel to try again.");
    }).finally(() => {
      if (active) setLoadingGroups(false);
    });
    return () => { active = false; };
  }, [api]);

  const handleStart = useCallback(async () => {
    // docs/80: a click is the moment the browser lets us ask; "someone joined" alerts need it later.
    requestAttentionPermission();
    const generation = epoch.current; revision.current++;
    copyRequest.current++; setCopyFeedback(null);
    setBusy(true);
    setError(null);
    setPromoted(false);
    const outcome = await startAttendedFlow(api, groupId, reason);
    if (epoch.current !== generation) return;
    setBusy(false);
    if (!outcome.ok) {
      setError(outcome.message);
      return;
    }
    writeSupportPref(browserStorage(), "lastGroup", groupId);
    setCreated(outcome.created);
    setSession(outcome.created.session);
    watchIdRef.current = outcome.created.session.id;
    setReason("");
    void loadSessions();
  }, [api, groupId, reason, loadSessions]);

  // Consent watch: while a session is live and non-terminal, refresh its state every couple of
  // seconds. A failed poll is silently retried (transient network); terminal states stop it.
  useEffect(() => {
    if (!session || busy || connecting || attendedPollDone(session.state)) return;
    let active = true;
    const generation = epoch.current;
    const timer = setInterval(() => {
      const id = watchIdRef.current;
      if (!id) return;
      const version = revision.current;
      void pollAttendedSession(api, id).then((latest) => {
        if (active && epoch.current === generation && revision.current === version && latest && watchIdRef.current === latest.id) {
          setSession(latest);
          setRows(previous => previous.map(row => row.id === latest.id ? latest : row));
          // If the guest cancelled the install consent dialog (not a hard failure), re-enable
          // the promote button so the technician can request it again. A hard failure or
          // success leaves `promoted` true — the technician reads the result message instead.
          const pr = latest.promote_result;
          if (pr && !pr.success) {
            const err = pr.error ?? "";
            if (err.includes("declined") || err.includes("cancelled") || err.includes("UAC")) {
              setPromoted(false);
            }
          }
        }
      });
    }, ATTENDED_POLL_MS);
    return () => { active = false; clearInterval(timer); };
  }, [api, session, busy, connecting]);

  const handleConnect = useCallback(async () => {
    if (!session) return;
    if (onOpenInApp?.(session.id)) return;
    const generation = epoch.current; revision.current++;
    setConnecting(true);
    setError(null);
    const outcome = await connectAttendedFlow(api, session.id);
    if (epoch.current !== generation) return;
    setConnecting(false);
    if (!outcome.ok) {
      setError(outcome.awaitingConsent ? "They have not approved yet." : outcome.message);
      return;
    }
    setSession(outcome.connected.session);
    onConnect(outcome.connected);
  }, [api, session, onConnect, onOpenInApp]);

  // docs/80: tell a technician who is in another window that the person opened the client / approved. Only for
  // this tab's own new session, and only on a real transition (the previous state is remembered per session).
  const lastStateRef = useRef<{ id: string; state: AttendedSessionRecord["state"] } | null>(null);
  useEffect(() => {
    if (!session) return;
    const prev = lastStateRef.current?.id === session.id ? lastStateRef.current.state : null;
    lastStateRef.current = { id: session.id, state: session.state };
    if (session.id !== created?.session.id) return;
    const message = supportJoinAlert(prev, session.state, autoConnect);
    if (message) alertIfAway(message);
  }, [session, created, autoConnect]);

  // docs/80 D2: connect by itself when the person approves this tab's own new session.
  useEffect(() => {
    if (!shouldAutoConnect({
      enabled: autoConnect,
      session,
      createdHereId: created?.session.id ?? null,
      alreadyTriedId: autoTriedRef.current,
      connecting: connecting || busy,
    })) return;
    autoTriedRef.current = session!.id;
    void handleConnect();
  }, [autoConnect, session, created, connecting, busy, handleConnect]);

  const handlePromote = useCallback(async () => {
    if (!session) return;
    const generation = epoch.current; revision.current++;
    setBusy(true);
    setError(null);
    try {
      await api.promoteAttendedSession(session.id);
      if (epoch.current === generation) setPromoted(true);
    } catch (e) {
      if (epoch.current === generation) setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (epoch.current === generation) setBusy(false);
    }
  }, [api, session]);

  const handleEnd = useCallback(async () => {
    if (!session) return;
    const generation = epoch.current; revision.current++;
    setBusy(true);
    setError(null);
    try {
      const ended = await api.endAttendedSession(session.id);
      if (epoch.current !== generation) return;
      setSession(ended);
      setRows(previous => showPast ? previous.map(row => row.id === ended.id ? ended : row) : previous.filter(row => row.id !== ended.id));
    } catch (e) {
      if (epoch.current === generation) setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (epoch.current === generation) setBusy(false);
    }
  }, [api, session, showPast]);

  async function copyInvitation(value: string, label: string) {
    if (!session) return;
    const id = session.id;
    const request = ++copyRequest.current;
    setCopyFeedback(null);
    try {
      await navigator.clipboard.writeText(value);
      if (copyRequest.current === request) setCopyFeedback({ id, message: `${label} copied.` });
    } catch {
      if (copyRequest.current === request) setCopyFeedback({ id, message: "Could not copy. Select and copy the code or link above." });
    }
  }

  function toggleAutoConnect(on: boolean) {
    setAutoConnect(on);
    writeSupportPref(browserStorage(), "autoConnect", on);
  }

  function togglePast() {
    const past = !showPast;
    setShowPast(past);
    void loadSessions(0, past);
  }

  const state = session?.state;
  const invitation = created?.session.id === session?.id ? created : null;
  const awaitingAutoConnect = autoConnect && !!invitation && !!state && !attendedPollDone(state) && state !== "active";
  function selectSession(row: AttendedSessionRecord) {
    copyRequest.current++; setCopyFeedback(null);
    revision.current++;
    watchIdRef.current = row.id;
    setSession(row); setPromoted(!!row.promote_result); setError(null);
  }

  return (
    <div className="panel panel--attended">
      <div className="panel__toolbar">
        <span className="panel__toolbar-title">Support</span>
        {error && (
          <span className="panel__toolbar-error" role="alert" data-testid="attended-error">
            {error}
          </span>
        )}
      </div>

      <div className="panel__form">
        <label className="panel__toolbar-field">
          What do they need help with? (optional, shown to them)
          <input
            data-testid="attended-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. printer setup"
          />
        </label>
        {groups.length > 1 && (
          <label className="panel__toolbar-field">
            Machine group
            <select
              data-testid="attended-group"
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
              disabled={loadingGroups || busy}
            >
              <option value="" disabled>Select a group…</option>
              {groupPickerOptions.map((group) => <option key={group.id} value={group.id}>{group.label}</option>)}
            </select>
          </label>
        )}
        <button
          className="panel__action"
          data-testid="attended-start"
          onClick={() => void handleStart()}
          disabled={busy || connecting || loadingGroups || !groups.some((group) => group.id === groupId)}
        >
          {busy && !created ? "Starting…" : "Start support session"}
        </button>
        <label className="panel__toolbar-field panel__toolbar-field--inline">
          <input
            type="checkbox"
            data-testid="attended-autoconnect"
            checked={autoConnect}
            onChange={(e) => toggleAutoConnect(e.target.checked)}
          />
          Connect automatically when they join
        </label>
      </div>
      {loadingGroups && <p role="status">Loading groups…</p>}
      {groupError && <p role="alert">{groupError}</p>}
      {!loadingGroups && !groupError && groups.length === 0 && (
        <p>Create a machine group under Machine groups, or ask your administrator for access to one.</p>
      )}

      {session && (
        <div className="panel__detail" data-testid="attended-detail">
          <h3>{session.reason || "Support session"}{groups.length > 1 && <> · {pathLabelFor(groupPathMap, session.group_id)}</>}</h3>
          {invitation && <>
          <p>Send them this link (or read them the code). Keep this page open until they join.</p>
          {/* data-code carries the RAW code for the e2e harness; the text shows the grouped form. */}
          <p
            className="panel__mono panel__code"
            data-testid="attended-code"
            data-code={invitation.join_code}
          >
            {invitation.code}
          </p>
          <p>
            <a data-testid="attended-join-url" href={invitation.join_url}>
              {invitation.join_url}
            </a>
          </p>
          <div className="panel__actions-row">
            <button type="button" className="panel__action" data-testid="attended-copy-link" onClick={() => void copyInvitation(new URL(invitation.join_url, window.location.href).href, "Link")}>Copy link</button>
            <button type="button" className="panel__action" data-testid="attended-copy-code" onClick={() => void copyInvitation(invitation.code, "Code")}>Copy code</button>
            <span role="status">{copyFeedback?.id === session.id ? copyFeedback.message : ""}</span>
          </div>
          </>}
          {!invitation && session.state === "pending" && <p>The code is shown only to whoever started the session. If it was lost, end this one and start a new session.</p>}
          <p>
            <span
              className="panel__badge"
              data-tone={attendedTone(session.state)}
              data-testid="attended-state"
            >
              {session.state}
            </span>{" "}
            <span data-testid="attended-hint">
              {connecting ? "Connecting…" : awaitingAutoConnect && state !== "consented"
                ? `${attendedStateHint(session.state)} You will be connected as soon as they approve.`
                : attendedStateHint(session.state)}
            </span>
            {session.consent_user && <> Approved by: {session.consent_user}.</>}
          </p>
          <div className="panel__actions-row">
            <button
              className="panel__action"
              data-testid="attended-connect"
              onClick={() => void handleConnect()}
              disabled={!state || !canConnectAttended(state) || connecting || busy}
            >
              {connecting ? "Connecting…" : "Connect"}
            </button>
            <button
              className="panel__action panel__action--danger"
              data-testid="attended-end"
              onClick={() => void handleEnd()}
              disabled={!state || attendedPollDone(state) || busy || connecting}
            >
              End
            </button>
          </div>
          <details className="panel__more" data-testid="attended-more">
            <summary>More options</summary>
            <div className="panel__actions-row">
              <button
                className="panel__action"
                data-testid="attended-promote"
                onClick={() => void handlePromote()}
                disabled={!state || !canConnectAttended(state) || busy || connecting || promoted}
              >
                {promoted ? "Installation requested…" : "Enable unattended access"}
              </button>
            </div>
            {(() => {
              const msg = promoteResultMessage(promoted, session.promote_result);
              if (msg.pending) {
                return (
                  <p className="panel__hint" data-testid="attended-promote-pending">
                    Waiting for them to approve the Windows administrator prompt…
                  </p>
                );
              }
              if (msg.text) {
                return (
                  <p
                    className="panel__hint"
                    data-testid="attended-promote-result"
                    data-success={String(session.promote_result?.success ?? false)}
                  >
                    {msg.text}
                  </p>
                );
              }
              return null;
            })()}
            <p className="panel__hint">
              Unattended access installs DeskRally on their PC so you can connect later without them; they approve
              a Windows administrator prompt.
            </p>
            <p>Invitation expires: <time dateTime={session.expires_at}>{new Date(session.expires_at).toLocaleString()}</time></p>
            <ManagedInstallDownload api={api} groupId={session.group_id} />
          </details>
        </div>
      )}

      <section aria-label="Shared support sessions" className="panel__detail">
        <h3>{showPast ? "All support sessions" : "In progress"}</h3>
        <div className="panel__actions-row">
          <button className="panel__action" onClick={() => void loadSessions(0)} disabled={listBusy}>Refresh</button>
          <button className="panel__action" data-testid="attended-toggle-past" onClick={togglePast} disabled={listBusy}>
            {showPast ? "Show only in progress" : "Show past sessions"}
          </button>
        </div>
        {listError && <p role="alert">{listError}</p>}
        {!listBusy && !listError && rows.length === 0 && <p>{showPast ? "No support sessions found." : "No support sessions in progress."}</p>}
        <ul>{rows.map(row => <li key={row.id}>
          <button className="panel__action" aria-pressed={session?.id === row.id}
            disabled={busy || connecting} onClick={() => selectSession(row)}>
            {row.reason || "Support session"}{groups.length > 1 && <> — {pathLabelFor(groupPathMap, row.group_id)}</>} — {row.state} — {new Date(row.created_at).toLocaleString()}
          </button>
        </li>)}</ul>
        {listBusy && <p role="status">Loading sessions…</p>}
        {hasMore && <button className="panel__action" disabled={listBusy} onClick={() => void loadSessions(nextOffset)}>Load more</button>}
      </section>
    </div>
  );
}
