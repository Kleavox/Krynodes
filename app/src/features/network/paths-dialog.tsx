import { Busy } from "@/components/busy";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  NO_PATH_NOTE,
  needsNoPathNote,
  networkFailure,
  pathLines,
} from "@/lib/network";
import type { NetworkView } from "@/types";

import { usePaths } from "./use-network";

export const pathsTitle = (name: string) => `Paths from ${name}`;

export function PathsBody({
  name,
  lines,
  error,
  note,
}: {
  name: string;
  lines: string[];
  error: string | null;
  note: boolean;
}) {
  return (
    <>
      {lines.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          There is no other member.
        </p>
      ) : (
        <ul aria-label={pathsTitle(name)} className="space-y-1 text-sm">
          {lines.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
      {note && <p className="text-sm text-muted-foreground">{NO_PATH_NOTE}</p>}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
    </>
  );
}

export function PathsDialog({
  node,
  name,
  view,
  onClose,
}: {
  node: string;
  name: string;
  view: NetworkView;
  onClose: () => void;
}) {
  const paths = usePaths();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{pathsTitle(name)}</DialogTitle>
          <DialogDescription>
            How {name} reaches each other member.
          </DialogDescription>
        </DialogHeader>
        {paths.isPending && (
          <p role="status" className="text-sm text-muted-foreground">
            <Busy>Reading paths</Busy>
          </p>
        )}
        <PathsBody
          name={name}
          lines={pathLines(view, node, paths.data?.paths)}
          error={paths.isError ? networkFailure(paths.error) : null}
          note={needsNoPathNote(node, paths.data?.paths)}
        />
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
