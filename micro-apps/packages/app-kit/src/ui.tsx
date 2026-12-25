import { StrictMode, useId, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { resultsFor, runPlan, type EnginePlan, type EnginePort, type EngineResults } from './engine.ts';
import { canonicalEnvelopeJson, createHandoff, type HandoffRequest } from './handoff.ts';
import { hostInvoke, publishToVault } from './host.ts';
import { formatQuantity, type QcCheck, type Quantity } from './quantity.ts';

export function mount(app: ReactNode): void {
  createRoot(document.getElementById('app')!).render(<StrictMode>{app}</StrictMode>);
}

export const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** Run something that can refuse, and keep the reason for the page. */
export function attempt<T>(work: () => T): { value: T; error: null } | { value: null; error: string } {
  try {
    return { value: work(), error: null };
  } catch (error) {
    return { value: null, error: messageOf(error) };
  }
}

export function Shell({ title, purpose, children }: { title: string; purpose: string; children: ReactNode }) {
  return (
    <main>
      <header>
        <h1>{title}</h1>
        <p>{purpose}</p>
      </header>
      {children}
    </main>
  );
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id}>
      <h2 id={id}>{title}</h2>
      {children}
    </section>
  );
}

export function Problem({ children }: { children: ReactNode }) {
  return children ? <p className="problem" role="alert">{children}</p> : null;
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

export function NumberField(props: { label: string; hint?: string; value: string; onChange: (value: string) => void }) {
  return (
    <Field label={props.label} hint={props.hint}>
      <input inputMode="decimal" value={props.value} onChange={(e) => props.onChange(e.target.value)} />
    </Field>
  );
}

export function Choice<T extends string>(props: {
  label: string;
  value: T;
  options: Record<T, string>;
  onChange: (value: T) => void;
}) {
  return (
    <Field label={props.label}>
      <select value={props.value} onChange={(e) => props.onChange(e.target.value as T)}>
        {(Object.entries(props.options) as Array<[T, string]>).map(([value, text]) => (
          <option key={value} value={value}>{text}</option>
        ))}
      </select>
    </Field>
  );
}

export function OpenFile({ label, accept, onText }: { label: string; accept: string; onText: (text: string, name: string) => void }) {
  return (
    <Field label={label}>
      <input
        type="file"
        accept={accept}
        onChange={async (e) => {
          const file = e.target.files?.[0];
          e.target.value = '';
          if (file) onText(await file.text(), file.name);
        }}
      />
    </Field>
  );
}

export function SaveFile({ name, text, type = 'application/json', children }: { name: string; text: string; type?: string; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={() => {
        const url = URL.createObjectURL(new Blob([text], { type }));
        const link = Object.assign(document.createElement('a'), { href: url, download: name });
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 10_000);
      }}
    >
      {children}
    </button>
  );
}

export function Amount({ q }: { q: Quantity }) {
  return (
    <span className={`amount ${q.status}`} title={q.status === 'refused' ? `Needs ${q.missing.join(', ')}` : undefined}>
      {formatQuantity(q)}
      {q.status === 'refused' && <small> needs {q.missing.join(', ')}</small>}
    </span>
  );
}

const CHECK_TEXT: Record<QcCheck['status'], string> = {
  pass: 'Pass',
  flagged: 'Check',
  missing_evidence: 'No evidence',
  not_evaluated: 'Not checked',
  refused: 'Refused',
};

export function Checks({ checks }: { checks: readonly QcCheck[] }) {
  return (
    <ul className="checks">
      {checks.map((c, i) => (
        <li key={i}>
          <strong className={`check ${c.status}`}>{CHECK_TEXT[c.status]}</strong>
          <span>{c.subject ? `${c.subject}: ` : ''}{c.detail}</span>
        </li>
      ))}
    </ul>
  );
}

export function Table({ head, rows, caption }: { head: string[]; rows: ReactNode[][]; caption: string }) {
  return (
    <div className="table">
      <table>
        <caption>{caption}</caption>
        <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
        <tbody>
          {rows.map((cells, i) => <tr key={i}>{cells.map((c, j) => <td key={j}>{c}</td>)}</tr>)}
        </tbody>
      </table>
    </div>
  );
}

/** Runs the plan when an engine is linked. Otherwise it offers the plan and takes the results back. */
export function EnginePanel({ plan, port, engineName, onResults }: {
  plan: EnginePlan;
  port: EnginePort | null;
  engineName: string;
  onResults: (results: EngineResults) => void;
}) {
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setProblem(null);
    try {
      onResults(await runPlan(plan, port!));
    } catch (error) {
      setProblem(messageOf(error));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      {port ? (
        <button type="button" className="primary" disabled={busy} onClick={run}>Calculate with {engineName}</button>
      ) : (
        <>
          <p>
            {engineName} is not connected to this page, so nothing is calculated here. Save the plan, have your agent
            run it with {engineName}, then open the results.
          </p>
          <div className="actions">
            <SaveFile name={`${plan.app}-plan.json`} text={`${JSON.stringify(plan, null, 2)}\n`}>Save plan</SaveFile>
            <OpenFile
              label="Open results"
              accept=".json,application/json"
              onText={(text) => {
                const { value, error } = attempt(() => resultsFor(plan, JSON.parse(text)));
                setProblem(error);
                if (value) onResults(value);
              }}
            />
          </div>
        </>
      )}
      <Problem>{problem}</Problem>
    </>
  );
}

export function HandoffPanel({ request, targets }: { request: Omit<HandoffRequest, 'toApp'>; targets: Record<string, string> }) {
  const [toApp, setToApp] = useState(Object.keys(targets)[0]!);
  const [note, setNote] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const invoke = hostInvoke();
  const made = attempt(() => createHandoff({ ...request, toApp }));
  return (
    <>
      <div className="actions">
        <Choice label="Send to" value={toApp} options={targets} onChange={setToApp} />
        {invoke ? (
          <button
            type="button"
            onClick={() => publishToVault(invoke, { ...request, toApp }).then(
              (folder) => { setNote(`Saved in ${folder}`); setProblem(null); },
              (error: unknown) => setProblem(messageOf(error)),
            )}
          >
            Send through the vault
          </button>
        ) : made.value && (
          <>
            <SaveFile name={request.fileName} text={request.payload} type={request.mimeType}>Save file</SaveFile>
            <SaveFile name="envelope.json" text={canonicalEnvelopeJson(made.value.envelope)}>Save handoff envelope</SaveFile>
          </>
        )}
      </div>
      {note && <p role="status">{note}</p>}
      <Problem>{problem ?? made.error}</Problem>
    </>
  );
}
