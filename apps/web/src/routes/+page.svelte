<script lang="ts">
import { t } from "@safe/i18n";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle } from "@safe/ui";

const copy = t("ar");

const desktopModules = [
  { id: "network", title: copy.desktop.networkMonitoring, status: "ready" },
  { id: "zeek", title: copy.desktop.attackDetection, status: "ready" },
  { id: "pcap", title: copy.desktop.packetCapture, status: "ready" },
  { id: "hunting", title: copy.desktop.threatHunting, status: "ready" },
];
</script>

<section class="mx-auto flex max-w-6xl flex-col gap-6 p-6">
  <header class="flex items-center justify-between border-b pb-4">
    <div>
      <h1 class="text-2xl font-bold">{copy.appName}</h1>
      <p class="text-sm text-muted-foreground">{copy.tagline}</p>
    </div>
    <Badge variant="outline">{copy.license.trial}</Badge>
  </header>

  <div class="grid gap-4 md:grid-cols-2">
    {#each desktopModules as mod}
      <Card>
        <CardHeader class="flex flex-row items-center justify-between">
          <CardTitle class="text-base">{mod.title}</CardTitle>
          <Badge>{mod.status}</Badge>
        </CardHeader>
        <CardContent>
          <Button variant="secondary" size="sm">فتح الوحدة</Button>
        </CardContent>
      </Card>
    {/each}
  </div>
</section>
