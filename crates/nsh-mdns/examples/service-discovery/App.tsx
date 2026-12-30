import { cleanup, mount, Scroll, signal, Text, View } from "nsh";
import { Window } from "nsh/desktop";
import { Mdns, MdnsAdvertiser, type MdnsEvent, type MdnsServiceInfo } from "nsh-mdns";

const SERVICE_TYPE = "_nshdemo._tcp.local.";
const INSTANCE_NAME = "nsh-demo-node";
const SERVICE_PORT = 48080;
const SERVICE_HOST = "nsh-demo-host.local.";
const SERVICE_TXT: Record<string, string> = {
  version: "1",
  proto: "nsh",
  role: "demo",
};

function formatError(err: unknown): string {
  if (err && typeof err === "object") {
    const code = "code" in err ? String((err as { code?: unknown }).code ?? "") : "";
    const message = "message" in err ? String((err as { message?: unknown }).message ?? err) : String(err);
    return code ? `[${code}] ${message}` : message;
  }
  return String(err);
}

function formatTxt(txt: Record<string, string>): string {
  const entries = Object.keys(txt)
    .sort()
    .map((key) => `${key}=${txt[key]}`);
  return entries.length > 0 ? entries.join(", ") : "(none)";
}

function ActionButton(props: { label: string; disabled?: boolean; primary?: boolean; onPress: () => void }) {
  const baseClass = props.primary
    ? "rounded-md bg-primary px-4 py-2 active:bg-primary/90"
    : "rounded-md border border-border bg-secondary px-4 py-2";
  const textClass = props.primary ? "text-primary-foreground" : "text-secondary-foreground";
  return (
    <View
      role="button"
      onPress={() => {
        if (!props.disabled) {
          props.onPress();
        }
      }}
      class={baseClass}
    >
      <Text class={textClass}>{props.label}</Text>
    </View>
  );
}

function App() {
  const status = signal("Idle — advertise a local service or discover peers");
  const advertised = signal("None");
  const browsing = signal(false);
  const busy = signal(false);
  const services = signal<MdnsServiceInfo[]>([]);

  let advertiser: MdnsAdvertiser | null = null;
  let advertisedFullname: string | null = null;
  let stopBrowseFn: (() => void) | null = null;

  const upsertService = (incoming: MdnsServiceInfo) => {
    const current = services();
    const next = current.filter((item) => item.fullname !== incoming.fullname);
    next.push(incoming);
    next.sort((a, b) => a.fullname.localeCompare(b.fullname));
    services.set(next);
  };

  const removeService = (fullname: string) => {
    services.set(services().filter((item) => item.fullname !== fullname));
  };

  const stopAll = () => {
    if (stopBrowseFn) {
      try {
        stopBrowseFn();
      } catch {
        // Ignore duplicate stop errors during teardown.
      }
      stopBrowseFn = null;
    }
    browsing.set(false);

    if (advertiser) {
      if (advertisedFullname) {
        try {
          advertiser.unregister(advertisedFullname);
        } catch {
          // Service may already be unregistered.
        }
        advertisedFullname = null;
      }
      advertiser.close();
      advertiser = null;
    }

    advertised.set("None");
    services.set([]);
    status.set("Stopped");
  };

  cleanup(() => {
    stopAll();
  });

  const advertiseService = () => {
    try {
      if (!advertiser) {
        advertiser = new MdnsAdvertiser();
      }
      const info = advertiser.register({
        serviceType: SERVICE_TYPE,
        instanceName: INSTANCE_NAME,
        port: SERVICE_PORT,
        hostName: SERVICE_HOST,
        addresses: ["127.0.0.1"],
        txt: SERVICE_TXT,
      });
      advertisedFullname = info.fullname;
      advertised.set(`${info.fullname} (port ${info.port})`);
      status.set(`Advertising ${info.fullname}`);
    } catch (err) {
      status.set(`Advertise failed: ${formatError(err)}`);
    }
  };

  const resolveOnce = async () => {
    busy.set(true);
    status.set(`Resolving ${SERVICE_TYPE}...`);
    try {
      const found = await Mdns.resolveOnce(SERVICE_TYPE, 3000);
      services.set(found);
      status.set(`Resolved ${found.length} service(s)`);
    } catch (err) {
      status.set(`Resolve failed: ${formatError(err)}`);
    } finally {
      busy.set(false);
    }
  };

  const startBrowse = () => {
    try {
      if (stopBrowseFn) {
        stopBrowseFn();
        stopBrowseFn = null;
      }
      stopBrowseFn = Mdns.browse(SERVICE_TYPE, (event: MdnsEvent) => {
        if (event.kind === "resolved" && event.service) {
          upsertService(event.service);
          status.set(`Discovered ${event.service.fullname}`);
        } else if (event.kind === "removed" && event.fullname) {
          removeService(event.fullname);
        }
      });
      browsing.set(true);
      status.set(`Browsing ${SERVICE_TYPE}`);
    } catch (err) {
      browsing.set(false);
      status.set(`Browse failed: ${formatError(err)}`);
    }
  };

  return (
    <Scroll class="flex-1 bg-background">
      <View class="p-6 gap-4">
        <Text class="text-2xl font-semibold text-foreground">mDNS / DNS-SD Service Discovery</Text>
        <Text class="text-sm text-muted-foreground">
          {`Service type: ${SERVICE_TYPE} · Instance: ${INSTANCE_NAME} · Port: ${SERVICE_PORT}`}
        </Text>

        <View class="flex-row gap-3">
          <ActionButton label="Advertise Service" primary disabled={busy()} onPress={advertiseService} />
          <ActionButton label="Resolve Once" disabled={busy()} onPress={() => void resolveOnce()} />
          <ActionButton label="Start Browse" disabled={busy()} onPress={startBrowse} />
          <ActionButton label="Stop All" disabled={busy()} onPress={stopAll} />
        </View>

        <View class="gap-1 rounded-md border border-border bg-card p-4">
          <Text class="text-sm font-medium text-foreground">{`Status: ${status()}`}</Text>
          <Text class="text-xs text-muted-foreground">{`Advertised: ${advertised()}`}</Text>
          <Text class="text-xs text-muted-foreground">{`Browsing: ${browsing() ? "active" : "stopped"}`}</Text>
          <Text class="text-xs text-muted-foreground">{`Discovered services: ${services().length}`}</Text>
        </View>

        <View class="gap-2">
          {services().map((svc) => (
            <View class="gap-1 rounded-md border border-border bg-card p-3">
              <Text class="text-sm font-semibold text-foreground">
                {`${svc.instanceName} · port ${svc.port}`}
              </Text>
              <Text class="text-xs text-muted-foreground">
                {`${svc.fullname} (${svc.addresses.join(", ") || svc.hostname})`}
              </Text>
              <Text class="text-xs text-muted-foreground">{`TXT: ${formatTxt(svc.txt)}`}</Text>
            </View>
          ))}
        </View>
      </View>
    </Scroll>
  );
}

mount(() => (
  <Window id="main" title="nsh-mdns Service Discovery Example" width={720} height={540}>
    {App}
  </Window>
));
