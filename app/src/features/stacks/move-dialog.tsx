import { parseMoveAddresses, type MoveAnswer } from "@krynodes/protocol";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";

import { Busy, Waiting } from "@/components/busy";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { runAction } from "@/features/actions/run-action";
import { useFleet } from "@/features/fleet/use-fleet";
import { useOneTimeCheck } from "@/features/network/one-time-check";
import {
  currentDocument,
  moveKey,
  movesApi,
  useMove,
  useRefreshStacks,
} from "@/lib/api";
import { ApiError } from "@/lib/http";
import { onProgress } from "@/lib/live";
import {
  archLine,
  consumerLine,
  CROWDED,
  fullLine,
  keptLine,
  movedRules,
  readAnswer,
  ruleLines,
  sizeText,
  startMove,
  type Measured,
} from "@/lib/move";
import { failure } from "@/lib/passkeys";
import { namesOf } from "@/lib/rules";
import type { SealDeps } from "@/lib/stacks";
import { cn } from "@/lib/utils";
import type { FleetNode, MoveView, StackNode } from "@/types";

const FRAME = "max-h-[90dvh] overflow-y-auto sm:max-w-lg";
const COPYING = /^Copying .+ of /u;
const STOPPING = "Stopping";

export const targetsFor = (
  source: FleetNode,
  fleet: FleetNode[],
  servers: StackNode[],
) =>
  fleet.filter(
    (one) =>
      one.id !== source.id &&
      one.kind === "server" &&
      one.address !== null &&
      one.online &&
      servers.some(
        (entry) => entry.nodeId === one.id && entry.docker === "ready",
      ),
  );

export const moveOffer = (
  answer: MoveAnswer,
  ticked: boolean,
): "none" | "blocked" | "ready" =>
  answer.refusal !== null
    ? "none"
    : answer.access === "full" && !ticked
      ? "blocked"
      : "ready";

export const cancelShown = (view: MoveView, lines: string[]) =>
  view.state === "running" && !lines.includes(STOPPING);

export const progressIds = (view: MoveView | undefined) =>
  [view?.receiveId, view?.moveId].filter(
    (one): one is string => typeof one === "string",
  );

export const addLine = (lines: string[], line: string) =>
  COPYING.test(line) && COPYING.test(lines.at(-1) ?? "")
    ? [...lines.slice(0, -1), line]
    : [...lines, line];

function List({
  label,
  items,
}: {
  label: string;
  items: { key: string; text: string; title?: string }[];
}) {
  return (
    <div className="space-y-1">
      <p className="font-medium">{label}</p>
      <ul className="space-y-0.5 text-muted-foreground">
        {items.map((item) => (
          <li key={item.key} title={item.title}>
            {item.text}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function MoveReview({
  project,
  source,
  target,
  measured,
  ticked,
  onTick,
}: {
  project: string;
  source: FleetNode;
  target: FleetNode;
  measured: Measured;
  ticked: boolean;
  onTick: (ticked: boolean) => void;
}) {
  const { answer, moved, prepared, document } = measured;
  const names = namesOf(document);
  const addresses = parseMoveAddresses(prepared.receive.addresses ?? "") ?? [];
  const rules = [
    ...ruleLines(document, moved),
    ...moved.kept.map((one) => keptLine(one, names, source.name)),
    ...(moved.tooMany ? [CROWDED] : []),
    ...moved.consumers.map((one) =>
      consumerLine(
        one,
        source.address ?? "--",
        target.address ?? "--",
        source.name,
      ),
    ),
  ];
  return (
    <div className="space-y-3 text-sm">
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
        <dt className="text-muted-foreground">Size</dt>
        <dd>{`${sizeText(answer.bytes)} in ${answer.files} files`}</dd>
        <dt className="text-muted-foreground">Access</dt>
        <dd>{answer.access === "full" ? "Full" : "Contained"}</dd>
      </dl>
      <details className="rounded-md border">
        <summary className="cursor-pointer px-3 py-2 font-medium">
          Compose File
        </summary>
        <pre className="max-h-48 overflow-auto border-t bg-muted p-2 font-mono text-xs whitespace-pre-wrap">
          {answer.text}
        </pre>
      </details>
      {answer.images.length > 0 && (
        <List
          label="Images"
          items={answer.images.map((one) => ({
            key: one.service,
            text: `${one.service}: ${one.reference}`,
            title: one.digest,
          }))}
        />
      )}
      {addresses.length > 0 && (
        <List
          label="Web Addresses That Follow"
          items={addresses.map((one) => ({
            key: one.hostname,
            text: `${one.hostname}: ${one.service} port ${one.port}. ${
              one.mode === "allow"
                ? `Only the people it lets in now, through the Access team ${prepared.receive.team ?? "--"}.`
                : "Anyone can open it."
            }`,
          }))}
        />
      )}
      {rules.length > 0 ? (
        <List
          label="Connections"
          items={rules.map((line) => ({ key: line, text: line }))}
        />
      ) : (
        <p className="text-muted-foreground">No rule in Connections changes.</p>
      )}
      {answer.refusal !== null ? (
        <p role="alert" className="text-destructive">
          {answer.refusal}
        </p>
      ) : (
        answer.access === "full" && (
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={ticked}
              onChange={(event) => onTick(event.target.checked)}
              className="mt-1"
            />
            <span>{fullLine(project, target.name)}</span>
          </label>
        )
      )}
    </div>
  );
}

export async function measureMove(
  client: QueryClient,
  source: FleetNode,
  target: FleetNode,
  project: string,
  signal: AbortSignal,
  deps: SealDeps,
): Promise<Measured> {
  const prepared = await movesApi.prepare({
    source: source.id,
    target: target.id,
    project,
  });
  const row = await runAction(
    client,
    source,
    {
      kind: "stack",
      action: "measure",
      name: project,
      title: `Measure ${project}`,
    },
    undefined,
    signal,
    deps,
  );
  if (row.status !== "done") {
    throw new Error(row.message ?? `Measure of ${project} failed.`);
  }
  const answer = await readAnswer(row.output);
  const current = await (deps.current ?? currentDocument)();
  if (!current) throw new Error("There is no private network.");
  return {
    prepared,
    answer,
    document: current.document,
    hash: current.hash,
    moved: movedRules(current.document, source.id, target.id, answer.network),
  };
}

function MoveProgress({ view, lines }: { view: MoveView; lines: string[] }) {
  return (
    <>
      {lines.length > 0 && (
        <ol aria-label="Progress" className="space-y-1 font-mono text-xs">
          {lines.map((line, index) => (
            <li key={index}>{line}</li>
          ))}
        </ol>
      )}
      {view.state === "running" && view.message === null ? (
        <p role="status" className="text-sm text-muted-foreground">
          <Busy>Moving</Busy>
        </p>
      ) : (
        <p
          role={view.state === "failed" ? "alert" : "status"}
          className={cn(
            "text-sm",
            view.state === "failed" && "text-destructive",
          )}
        >
          {view.message ?? "--"}
        </p>
      )}
      {view.note && (
        <p className="text-sm text-muted-foreground">{view.note}</p>
      )}
    </>
  );
}

export const afterFailure = (measured: Measured | null, cause: unknown) => ({
  measured:
    cause instanceof ApiError && cause.code === "STALE" ? null : measured,
  error: failure(cause),
});

type Step = "measure" | "move" | "cancel" | null;

export function MovePick({
  project,
  source,
  targets,
  targetId,
  onTarget,
  measured,
  ticked,
  onTick,
  error,
  busy,
  panel,
  onClose,
  onMeasure,
  onMove,
}: {
  project: string;
  source: FleetNode;
  targets: FleetNode[];
  targetId: string;
  onTarget: (id: string) => void;
  measured: Measured | null;
  ticked: boolean;
  onTick: (ticked: boolean) => void;
  error: string | null;
  busy: Step;
  panel?: ReactNode;
  onClose: () => void;
  onMeasure: () => void;
  onMove: () => void;
}) {
  const target = targets.find((one) => one.id === targetId);
  const idle = busy === null;
  const offer = measured ? moveOffer(measured.answer, ticked) : "none";
  const processors = target ? archLine(project, source, target) : null;
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor="move-target">To Server</Label>
        <Select value={targetId} disabled={!idle} onValueChange={onTarget}>
          <SelectTrigger id="move-target" className="w-full">
            <SelectValue placeholder="Choose a server" />
          </SelectTrigger>
          <SelectContent>
            {targets.map((one) => (
              <SelectItem key={one.id} value={one.id}>
                {one.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {targets.length === 0 && (
          <p className="text-xs text-muted-foreground">
            No other server in the private network is online with Docker.
          </p>
        )}
        {processors && <p className="text-sm">{processors}</p>}
      </div>
      {panel}
      {measured && target && (
        <MoveReview
          project={project}
          source={source}
          target={target}
          measured={measured}
          ticked={ticked}
          onTick={onTick}
        />
      )}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      {busy === "measure" && (
        <p role="status" className="text-sm text-muted-foreground">
          <Busy>{`Measuring ${project}`}</Busy>
        </p>
      )}
      <DialogFooter>
        <Button variant="ghost" disabled={!idle} onClick={onClose}>
          Close
        </Button>
        <Button
          variant={measured ? "outline" : "default"}
          disabled={!target || !idle}
          onClick={onMeasure}
        >
          Measure
        </Button>
        {offer !== "none" && (
          <Button disabled={offer !== "ready" || !idle} onClick={onMove}>
            {busy === "move" ? <Waiting /> : "Move"}
          </Button>
        )}
      </DialogFooter>
    </>
  );
}

export function MoveDialog({
  node,
  project,
  servers,
  running,
  onClose,
}: {
  node: FleetNode;
  project: string;
  servers: StackNode[];
  running?: MoveView;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const refresh = useRefreshStacks();
  const nodes = useFleet().data ?? [];
  const { check, panel } = useOneTimeCheck();
  const targets = targetsFor(node, nodes, servers);
  const [targetId, setTargetId] = useState("");
  const [measured, setMeasured] = useState<Measured | null>(null);
  const [ticked, setTicked] = useState(false);
  const [busy, setBusy] = useState<Step>(null);
  const [error, setError] = useState<string | null>(null);
  const [moveId, setMoveId] = useState<string | null>(running?.id ?? null);
  const [lines, setLines] = useState<string[]>([]);
  const [cancelled, setCancelled] = useState<string | null>(null);
  const view = useMove(moveId).data ?? running;
  const listened = progressIds(view).join(",");
  const quit = useRef<AbortController | null>(null);
  useEffect(() => () => quit.current?.abort(), []);
  useEffect(() => {
    const ids = listened.split(",");
    return onProgress(({ id, line }) => {
      if (ids.includes(id)) setLines((now) => addLine(now, line));
    });
  }, [listened]);
  const target = targets.find((one) => one.id === targetId);
  const nameOf = (id: string) =>
    nodes.find((one) => one.id === id)?.name ??
    servers.find((one) => one.nodeId === id)?.name ??
    "--";
  const idle = busy === null;
  const failed = (cause: unknown) => {
    const next = afterFailure(measured, cause);
    setMeasured(next.measured);
    setError(next.error);
  };

  const measure = async () => {
    if (!target) return;
    setBusy("measure");
    setError(null);
    setMeasured(null);
    setTicked(false);
    quit.current = new AbortController();
    try {
      setMeasured(
        await measureMove(client, node, target, project, quit.current.signal, {
          check,
        }),
      );
    } catch (cause) {
      setError(afterFailure(null, cause).error);
    } finally {
      setBusy(null);
    }
  };

  const move = () => {
    if (!measured || !target) return;
    setBusy("move");
    setError(null);
    void startMove(
      project,
      measured,
      { source: node, target, nodes },
      { check },
    )
      .then((started) => {
        client.setQueryData(moveKey(started.view.id), started.view);
        setMoveId(started.view.id);
        refresh();
      }, failed)
      .finally(() => setBusy(null));
  };

  const cancel = () => {
    setBusy("cancel");
    setError(null);
    void runAction(
      client,
      node,
      {
        kind: "stack",
        action: "cancel",
        name: project,
        title: `Cancel the move of ${project}`,
      },
      undefined,
      undefined,
      { check },
    )
      .then(
        (row) => setCancelled(row.message ?? "--"),
        (cause: unknown) => setError(failure(cause)),
      )
      .finally(() => setBusy(null));
  };

  if (view) {
    return (
      <Dialog open onOpenChange={(open) => !open && onClose()}>
        <DialogContent className={FRAME}>
          <DialogHeader>
            <DialogTitle>{`Move ${project}`}</DialogTitle>
            <DialogDescription>
              {`${project} moves from ${nameOf(view.source)} to ${nameOf(view.target)}.`}
            </DialogDescription>
          </DialogHeader>
          {panel}
          <MoveProgress view={view} lines={lines} />
          {cancelled && <p className="text-sm">{cancelled}</p>}
          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
          <DialogFooter>
            <Button variant="ghost" onClick={onClose}>
              Close
            </Button>
            {cancelShown(view, lines) && (
              <Button variant="destructive" disabled={!idle} onClick={cancel}>
                {busy === "cancel" ? <Waiting /> : "Cancel"}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <Dialog open onOpenChange={(open) => !open && idle && onClose()}>
      <DialogContent className={FRAME} showCloseButton={idle}>
        <DialogHeader>
          <DialogTitle>{`Move ${project}`}</DialogTitle>
          <DialogDescription>
            {`${project} moves from ${node.name} to another server with its data, and stays stopped on ${node.name}. Measure and Move are each signed with your passkey.`}
          </DialogDescription>
        </DialogHeader>
        <MovePick
          project={project}
          source={node}
          targets={targets}
          targetId={targetId}
          onTarget={(id) => {
            setTargetId(id);
            setMeasured(null);
            setTicked(false);
            setError(null);
          }}
          measured={measured}
          ticked={ticked}
          onTick={setTicked}
          error={error}
          busy={busy}
          panel={panel}
          onClose={onClose}
          onMeasure={() => void measure()}
          onMove={move}
        />
      </DialogContent>
    </Dialog>
  );
}
