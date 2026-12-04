import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { PathsBody, pathsTitle } from "./paths-dialog";

const body = (lines: string[], error: string | null = null, note = false) =>
  renderToStaticMarkup(
    <PathsBody name="server-1" lines={lines} error={error} note={note} />,
  );

describe("the paths dialog", () => {
  it("is titled by the member and lists one line per peer", () => {
    expect(pathsTitle("server-1")).toBe("Paths from server-1");
    const html = body(["server-2: Direct", "laptop-1: Via server-2"]);
    expect(html).toContain('aria-label="Paths from server-1"');
    expect(html.match(/<li/gu)).toHaveLength(2);
    expect(html).toContain("server-2: Direct");
    expect(html).toContain("laptop-1: Via server-2");
  });

  it("explains No path only when the hub found no server to carry it", () => {
    const note =
      "No server could carry it. A server whose firewall lets UDP 51820–52175 in can.";
    expect(
      body(["server-2: No path", "laptop-1: Direct"], null, true),
    ).toContain(note);
    expect(body(["server-2: No path", "laptop-1: Direct"])).not.toContain(note);
    expect(body(["server-2: Trying direct", "laptop-1: Direct"])).not.toContain(
      note,
    );
    expect(body(["server-2: --", "laptop-1: Via --"])).not.toContain(note);
  });

  it("says why it cannot load", () => {
    const html = body(["server-2: --"], "Nothing answered.");
    expect(html).toContain('role="alert"');
    expect(html).toContain("Nothing answered.");
    expect(body(["server-2: --"])).not.toContain('role="alert"');
  });

  it("says when there is no other member", () => {
    expect(body([])).toContain("There is no other member.");
  });
});
