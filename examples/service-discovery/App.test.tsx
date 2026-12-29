import { expect, open, test } from "nsh/test";

test("advertises a local DNS-SD service, resolves it, browses, and shuts down cleanly", async () => {
  const app = await open("./App.tsx", { network: "live" });

  await app.press("Advertise Service");
  await app.waitFor("text:Advertised: nsh-demo-node._nshdemo._tcp.local. (port 48080)");

  await app.press("Resolve Once");
  await app.waitFor("text:nsh-demo-node · port 48080", { timeout: 10000 });
  expect(
    app.texts().some((line) => line.includes("proto=nsh") && line.includes("version=1")),
  ).toBe(true);

  await app.press("Start Browse");
  await app.waitFor("text:Browsing: active", { timeout: 10000 });

  await app.press("Stop All");
  await app.waitFor("text:Status: Stopped");
  expect(app.texts().some((line) => line.includes("Advertised: None"))).toBe(true);
  expect(app.texts().some((line) => line.includes("Browsing: stopped"))).toBe(true);
});
