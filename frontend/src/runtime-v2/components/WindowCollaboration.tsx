import { Popover, Select } from "@mantine/core";
import { Bot, CheckCircle2, Info, MessageSquare, Send, UserRound } from "lucide-react";
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { RuntimeV2Client } from "../api/client.js";
import type {
  WindowCollaborationKind,
  WindowCollaborationMessage,
  WindowCollaborationPriority,
} from "../api/windowCollaboration.js";
import { translate, type RuntimeLanguage } from "../../runtime_i18n.js";
import { clockTime, shortId } from "../model/format.js";
import type { WindowLinkedSession } from "../model/types.js";
import { useWindowCollaboration } from "../state/useWindowCollaboration.js";
import { postWindowCollaboration } from "../api/windowCollaboration.js";

/** One delivery state per message; a pending ACK request qualifies it instead of adding a chip. */
function deliveryLabel(row: WindowCollaborationMessage, t: (source: string) => string): string | null {
  if (row.source === "peer" && row.direction === "inbound") return null;
  if (row.source === "window") return null;
  if (row.first_ack_observed_at_ms != null) return t("Acknowledged");
  const delivery = row.first_projected_at_ms != null ? t("Included in tool result") : t("Saved");
  return row.requires_ack ? delivery + " · " + t("Awaiting ACK") : delivery;
}

function participantLabel(row: WindowCollaborationMessage, t: (source: string) => string): string {
  if (row.source === "operator") return t("You");
  if (row.source === "window") return t("This Window");
  if (row.direction === "outbound") return t("This Window → Peer Window");
  return t("Peer Window");
}

function kindLabel(kind: WindowCollaborationKind, t: (source: string) => string): string {
  const labels: Record<WindowCollaborationKind, string> = {
    note: "Note",
    proposal: "Proposal",
    question: "Question",
    answer: "Answer",
    decision: "Decision",
    risk: "Risk",
    progress: "Progress",
    guidance: "Guidance",
    todo: "Todo",
  };
  return t(labels[kind] || kind);
}

function priorityLabel(priority: WindowCollaborationPriority, t: (source: string) => string): string {
  return priority === "high"
    ? t("High priority")
    : priority === "low"
      ? t("Low priority")
      : t("Normal");
}

export function WindowCollaboration({
  client, windowKey, selectedSessionId, sessions = [], onSelectSession, language, onUnauthorized, active = true,
}: {
  client: RuntimeV2Client;
  windowKey: string;
  /** The Window's single Session focus, shared with the activity filter. */
  selectedSessionId: string;
  sessions?: WindowLinkedSession[];
  onSelectSession?: (sessionId: string) => void;
  language: RuntimeLanguage;
  onUnauthorized: () => void;
  active?: boolean;
}) {
  const t = (source: string) => translate(source, language);
  const [message, setMessage] = useState("");
  const [messageKind, setMessageKind] = useState<WindowCollaborationKind>("guidance");
  const [priority, setPriority] = useState<WindowCollaborationPriority>("normal");
  const [requiresAck, setRequiresAck] = useState(true);
  const [ruoshuiPreviewId, setRuoshuiPreviewId] = useState("");
  const [ruoshuiApprovalCode, setRuoshuiApprovalCode] = useState("");
  const [ruoshuiPlanSha256, setRuoshuiPlanSha256] = useState("");
  const [ruoshuiApprovalBusy, setRuoshuiApprovalBusy] = useState(false);
  const [ruoshuiApprovalStatus, setRuoshuiApprovalStatus] = useState<"idle" | "success" | "denied" | "unknown">("idle");
  const [ruoshuiApprovalOpen, setRuoshuiApprovalOpen] = useState(false);
  const followLatest = useRef(true);
  const [hasNewMessages, setHasNewMessages] = useState(false);
  const threadRef = useRef<HTMLDivElement | null>(null);
  const historyAnchor = useRef<{ height: number; top: number } | null>(null);
  const state = useWindowCollaboration(client, windowKey, onUnauthorized, active);
  const sending = state.sendState === "sending";
  const uncertain = state.sendState === "uncertain";
  const messages = state.transcript?.messages || [];
  const byId = new Map(messages.map(row => [row.message_id, row]));
  const answered = new Set(messages.map(row => row.reply_to_message_id).filter(Boolean));
  const contextOptions = [
    { value: "", label: t("No Session context") },
    ...(selectedSessionId && !sessions.some(session => session.workflow_session_id === selectedSessionId)
      ? [{ value: selectedSessionId, label: t("Session") + " · " + shortId(selectedSessionId, 14, 6) }] : []),
    ...sessions.map((session, index) => ({ value: session.workflow_session_id,
      label: (session.title || t("Work Session") + " " + (index + 1)) + " · " + shortId(session.workflow_session_id, 14, 6) })),
  ];
  useLayoutEffect(() => {
    const node = threadRef.current, anchor = historyAnchor.current;
    if (node && anchor) {
      node.scrollTop = anchor.top + Math.max(0, node.scrollHeight - anchor.height);
      historyAnchor.current = null;
    }
  }, [messages]);
  useEffect(() => {
    setMessage(""); followLatest.current = true; setHasNewMessages(false); historyAnchor.current = null;
    setRuoshuiPreviewId(""); setRuoshuiApprovalCode(""); setRuoshuiPlanSha256("");
    setRuoshuiApprovalStatus("idle");
    setRuoshuiApprovalOpen(false);
  }, [client, windowKey]);
  const sendError = state.sendError === "conflict"
    ? t("Message could not be sent. Send it again.")
    : state.sendError === "context"
      ? t("Session context is no longer available. Choose another Session context or none, then send again.")
      : state.sendError === "unavailable"
        ? t("Collaboration is unavailable for this Window.")
        : state.sendError === "failed"
          ? t("Message could not be sent.")
          : null;

  useEffect(() => {
    const node = threadRef.current;
    if (!node) return;
    if (state.browsingHistory) return;
    if (followLatest.current) node.scrollTop = node.scrollHeight;
    else setHasNewMessages(true);
  }, [messages.length, messages.at(-1)?.message_id]);

  // This is an explicit operator-console click, not a model-generated
  // plugin_tool argument or an automatic confirmation from chat content.
  const approveRuoshuiExactPlan = async () => {
    if (!selectedSessionId || ruoshuiApprovalBusy || !state.transcript?.can_send
        || !/^[0-9a-f]{32}$/.test(ruoshuiPreviewId)
        || !/^[A-HJ-NP-Z2-9]{8}$/.test(ruoshuiApprovalCode)
        || !/^[0-9a-f]{64}$/.test(ruoshuiPlanSha256)) return;
    setRuoshuiApprovalBusy(true);
    setRuoshuiApprovalStatus("idle");
    try {
      const response = await postWindowCollaboration(client, {
        client_window_key: windowKey,
        context_session_id: selectedSessionId,
        // Never persist the approval code in the shared Window transcript.
        message: "Ruoshui Bitable exact plan approval (details withheld)",
        kind: "decision",
        priority: "high",
        requires_ack: true,
        delivery_key: crypto.randomUUID(),
        ruoshui_bitable_approval: {
          preview_id: ruoshuiPreviewId,
          approval_code: ruoshuiApprovalCode,
          preview_sha256: ruoshuiPlanSha256,
        },
      });
      if (response?.status === 401) onUnauthorized();
      if (response?.ok && typeof response.data?.message_id === "string") {
        setRuoshuiApprovalStatus("success");
        setRuoshuiApprovalCode("");
        // Confirmation is single-use and will be lost on Server restart.
        state.latest();
      } else {
        setRuoshuiApprovalStatus(response?.status && response.status < 500 ? "denied" : "unknown");
      }
    } catch {
      // No blind retry after network uncertainty; request a fresh preview.
      setRuoshuiApprovalStatus("unknown");
    } finally {
      setRuoshuiApprovalBusy(false);
    }
  };

  const submit = () => {
    const text = message.trim();
    if (!text || sending || !state.transcript?.can_send) return;
    void state.send(
      text,
      selectedSessionId || null,
      messageKind,
      priority,
      requiresAck,
    ).then(ok => {
      if (ok) setMessage("");
    });
  };

  return (
    <section className="window-collaboration" aria-label={t("Collaboration")}>
      <header className="window-collaboration-toolbar">
        <span className="window-collaboration-title-icon"><MessageSquare size={16} /></span>
        <div>
          <strong>{t("Collaboration")}</strong>
          <small aria-live="polite">
            {messages.length
              ? t("Messages: {count}").replace("{count}", new Intl.NumberFormat(language).format(messages.length)
                + (state.transcript?.truncated ? "+" : ""))
              : t("Leave a message or instruction for this Window")}
          </small>
          {hasNewMessages && <button type="button" className="text-button" onClick={() => {
            const node = threadRef.current;
            if (node) node.scrollTop = node.scrollHeight;
            followLatest.current = true;
            setHasNewMessages(false);
          }}>{t("View new messages")}</button>}
        </div>
        <Popover position="bottom-end" offset={6} width={300}>
          <Popover.Target>
            <button type="button" className="text-button window-collaboration-semantics-toggle">
              <Info size={13} aria-hidden="true" />{t("Delivery states")}
            </button>
          </Popover.Target>
          <Popover.Dropdown className="window-collaboration-semantics-popover">
            {t("Saved messages remain in history. ACK confirms model context, not acceptance or completion. A reply is shown separately.")}
          </Popover.Dropdown>
        </Popover>
      </header>

      <div className="window-collaboration-thread" ref={threadRef} onScroll={() => {
        const node = threadRef.current;
        if (!node) return;
        followLatest.current = node.scrollHeight - node.scrollTop - node.clientHeight < 48;
        if (followLatest.current) setHasNewMessages(false);
      }}>
        {state.error && (
          <div className="window-collaboration-banner" role="status">
            {state.readError === "access"
              ? t("The current access key cannot collaborate (session:collaborate is required). Reconnect with a collaboration-enabled key.")
              : state.readError === "unavailable"
                ? t("Window collaboration history is unavailable or has changed. Refresh to retry.")
                : t("Messages could not be refreshed.")}
          </div>
        )}

        {(state.transcript?.truncated || state.browsingHistory) && <div className="window-collaboration-history-note">
          {state.transcript?.truncated && <button type="button" className="text-button" disabled={state.loadingHistory} onClick={() => {
            const node = threadRef.current;
            if (node) historyAnchor.current = { height: node.scrollHeight, top: node.scrollTop };
            followLatest.current = false;
            void state.loadOlder();
          }}>{state.loadingHistory ? t("Loading history…") : t("Load earlier messages")}</button>}
          {state.browsingHistory && <button type="button" className="text-button" onClick={() => {
            historyAnchor.current = null; followLatest.current = true; setHasNewMessages(false); state.latest();
          }}>{t("Return to latest messages")}</button>}
        </div>}
        {messages.map((row, index) => {
          const status = deliveryLabel(row, t);
          // Only the operator writes from this side; every Window-authored row stays opposite.
          const outgoing = row.source === "operator";
          const date = new Date(row.created_at_ms);
          const previousDate = index > 0 ? new Date(messages[index - 1].created_at_ms).toDateString() : null;
          const reply = row.reply_to_message_id ? byId.get(row.reply_to_message_id) : null;
          return (
            <Fragment key={row.message_id}>
            {date.toDateString() !== previousDate && <div className="window-collaboration-history-note"><time dateTime={date.toISOString()}>{date.toLocaleDateString(language)}</time></div>}
            <article
              className={"window-collaboration-message " + (outgoing ? "outgoing" : "incoming")}
              data-message-id={row.message_id}
            >
              <span className="window-collaboration-avatar" aria-hidden="true">
                {row.source === "operator" ? <UserRound size={15} /> : <Bot size={15} />}
              </span>
              <div className="window-collaboration-bubble">
                <header>
                  <strong title={row.peer_id || undefined}>{participantLabel(row, t)}</strong>
                  <time dateTime={date.toISOString()} title={date.toLocaleString(language)}>{clockTime(row.created_at_ms)}</time>
                </header>
                {row.reply_to_message_id && <blockquote className="window-collaboration-reply">
                  <strong>{t("Reply to")}</strong>{" "}{reply ? reply.message.slice(0, 180) : t("Earlier message")}
                </blockquote>}
                <p>{row.message}</p>
                <footer>
                  <span className="window-collaboration-meta-chip">{kindLabel(row.kind, t)}</span>
                  {answered.has(row.message_id) && <span className="window-collaboration-meta-chip">{t("Reply received")}</span>}
                  {row.priority !== "normal" && (
                    <span className={"window-collaboration-meta-chip priority-" + row.priority}>
                      {priorityLabel(row.priority, t)}
                    </span>
                  )}
                  {status && (
                    <span className="window-collaboration-delivery">
                      <CheckCircle2 size={12} /> {status}
                    </span>
                  )}
                  {row.context_session_id && (
                    <span className="window-collaboration-session" title={row.context_session_id}>
                      {t("Session")} · {shortId(row.context_session_id)}
                    </span>
                  )}
                </footer>
              </div>
            </article>
            </Fragment>
          );
        })}

        {state.transcript && !messages.length && (
          <div className="window-collaboration-empty">
            <span><MessageSquare size={20} /></span>
            <strong>{t("No messages yet")}</strong>
            <small>{t("Send a note or instruction to this Window.")}</small>
          </div>
        )}
        {state.browsingHistory && <p className="window-collaboration-history-note">{t("Reading saved history. New messages do not replace this page.")}</p>}
      </div>

      <form
        className="window-collaboration-composer"
        onSubmit={event => {
          event.preventDefault();
          submit();
        }}
      >
        <div className="window-collaboration-compose-box">
          <textarea
            aria-label={t("Message this Window")}
            placeholder={t("Send a message to this Window…")}
            value={message}
            maxLength={8000}
            rows={2}
            disabled={sending || uncertain || !state.transcript?.can_send}
            onChange={event => setMessage(event.currentTarget.value)}
            onKeyDown={event => {
              if (!event.nativeEvent.isComposing && (event.metaKey || event.ctrlKey) && event.key === "Enter") {
                event.preventDefault();
                submit();
              }
            }}
          />
          <div className="window-collaboration-compose-footer">
            <div className="window-collaboration-compose-options">
              <label>
                <span>{t("Type")}</span>
                <Select aria-label={t("Message type")} value={messageKind} disabled={sending || uncertain}
                  allowDeselect={false} size="xs"
                  onChange={value => { if (value !== null) setMessageKind(value as WindowCollaborationKind); }}
                  data={["guidance", "note", "question", "todo"].map(value => ({ value, label: t(value[0].toUpperCase() + value.slice(1)) }))} />
              </label>
              <label>
                <span>{t("Priority")}</span>
                <Select aria-label={t("Message priority")} value={priority} disabled={sending || uncertain}
                  allowDeselect={false} size="xs"
                  onChange={value => { if (value !== null) setPriority(value as WindowCollaborationPriority); }}
                  data={["normal", "high", "low"].map(value => ({ value, label: t(value[0].toUpperCase() + value.slice(1)) }))} />
              </label>
              {contextOptions.length > 1 && (
                <label className="window-collaboration-context">
                  <span>{t("Session")}</span>
                  <Select aria-label={t("Session context")} value={selectedSessionId} allowDeselect={false} size="xs"
                    disabled={sending || uncertain || !onSelectSession} title={selectedSessionId || undefined}
                    onChange={value => onSelectSession?.(value ?? "")} data={contextOptions} />
                </label>
              )}
              <label className="window-collaboration-ack-toggle">
                <input
                  type="checkbox"
                  checked={requiresAck}
                  disabled={sending || uncertain}
                  onChange={event => setRequiresAck(event.currentTarget.checked)}
                />
                <span>{t("Require ACK")}</span>
              </label>
            </div>
            <button type="submit" className="window-collaboration-send" title={t("⌘/Ctrl + Enter to send")}
              aria-keyshortcuts="Control+Enter Meta+Enter"
              disabled={sending || !message.trim() || !state.transcript?.can_send}>
              <Send size={14} />
              {sending ? t("Sending…") : uncertain ? t("Retry") : t("Send")}
            </button>
          </div>
        </div>
        {uncertain && (
          <p className="window-collaboration-send-status" role="status">
            {t("Send status unknown. Retry this message.")}
          </p>
        )}
        {!uncertain && sendError && (
          <p className="window-collaboration-send-status error" role="status">{sendError}</p>
        )}
      </form>
      {selectedSessionId && state.transcript?.can_send && (
        <details open={ruoshuiApprovalOpen} className="window-collaboration-ruoshui-approval" aria-label="Ruoshui Feishu manual approval">
          <summary onClick={event => {
            event.preventDefault();
            setRuoshuiApprovalOpen(open => !open);
          }}>若水飞书：单次写入确认 / Exact write approval</summary>
          {ruoshuiApprovalOpen && (<>
          <p>
            先核对 ChatGPT 里的 Base、Table、操作、记录数和计划 SHA-256。
            这里由已登录的 WebCodex 操作员手动确认，不会直接向飞书写入。
          </p>
          <fieldset disabled={ruoshuiApprovalBusy}>
            <label>Preview ID
              <input aria-label="Ruoshui preview ID" value={ruoshuiPreviewId}
                autoComplete="off" maxLength={32}
                onChange={event => setRuoshuiPreviewId(event.currentTarget.value.trim())} />
            </label>
            <label>Approval code
              <input aria-label="Ruoshui approval code" type="password" value={ruoshuiApprovalCode}
                autoComplete="off" maxLength={8}
                onChange={event => setRuoshuiApprovalCode(event.currentTarget.value.trim())} />
            </label>
            <label>Plan SHA-256
              <input aria-label="Ruoshui plan SHA-256" value={ruoshuiPlanSha256}
                autoComplete="off" maxLength={64}
                onChange={event => setRuoshuiPlanSha256(event.currentTarget.value.trim())} />
            </label>
            <button type="button"
              disabled={!/^[0-9a-f]{32}$/.test(ruoshuiPreviewId)
                || !/^[A-HJ-NP-Z2-9]{8}$/.test(ruoshuiApprovalCode)
                || !/^[0-9a-f]{64}$/.test(ruoshuiPlanSha256)}
              onClick={() => { void approveRuoshuiExactPlan(); }}>
              {ruoshuiApprovalBusy ? "正在登记…" : "仅批准该精确写入计划"}
            </button>
          </fieldset>
          {ruoshuiApprovalStatus === "success" && <p role="status">Host 已登记一次性批准。仍须由正式 Owner 通过独立回执验证后才能写入。</p>}
          {ruoshuiApprovalStatus === "denied" && <p role="alert">Host 拒绝批准：检查当前操作员身份、Runner、Session 和计划信息。</p>}
          {ruoshuiApprovalStatus === "unknown" && <p role="alert">登记结果不确定：不要重复提交旧批准码，请取得新的 Preview。</p>}
          </>)}
        </details>
      )}
    </section>
  );
}
