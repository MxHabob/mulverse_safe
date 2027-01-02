const storage = globalThis.chrome?.storage?.local;

const statusBadge = document.getElementById("status-badge");
const currentHostEl = document.getElementById("current-host");
const toggleBtn = document.getElementById("toggle-shield");
const blockedEl = document.getElementById("blocked-count");
const domainInput = document.getElementById("domain-input");
const addDomainBtn = document.getElementById("add-domain");
const domainListEl = document.getElementById("domain-list");

let state = {
  enabled: true,
  blockedCount: 0,
  vaultDomains: ["mulverse.com"],
};

function render() {
  statusBadge.textContent = state.enabled ? "محمي · Active" : "متوقف · Paused";
  statusBadge.classList.toggle("off", !state.enabled);
  toggleBtn.textContent = state.enabled ? "مفعّل" : "معطّل";
  blockedEl.textContent = String(state.blockedCount || 0);

  domainListEl.innerHTML = "";
  for (const domain of state.vaultDomains) {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.dir = "ltr";
    chip.textContent = domain;

    const rm = document.createElement("button");
    rm.type = "button";
    rm.textContent = "×";
    rm.onclick = async () => {
      state.vaultDomains = state.vaultDomains.filter((d) => d !== domain);
      await storage?.set({ vaultDomains: state.vaultDomains });
      render();
    };
    chip.appendChild(rm);
    domainListEl.appendChild(chip);
  }
}

async function init() {
  if (globalThis.chrome?.tabs?.query) {
    const tabs = await globalThis.chrome.tabs.query({
      active: true,
      currentWindow: true,
    });
    const rawUrl = tabs?.[0]?.url;
    if (rawUrl) {
      try {
        currentHostEl.textContent = new URL(rawUrl).hostname;
      } catch {
        currentHostEl.textContent = "—";
      }
    }
  }
  if (storage) {
    const saved = await storage.get([
      "enabled",
      "blockedCount",
      "vaultDomains",
    ]);
    if (typeof saved.enabled === "boolean") state.enabled = saved.enabled;
    if (typeof saved.blockedCount === "number")
      state.blockedCount = saved.blockedCount;
    if (Array.isArray(saved.vaultDomains))
      state.vaultDomains = saved.vaultDomains;
  }
  render();
}

toggleBtn?.addEventListener("click", async () => {
  state.enabled = !state.enabled;
  await storage?.set({ enabled: state.enabled });
  render();
});

addDomainBtn?.addEventListener("click", async () => {
  const val = String(domainInput?.value || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/[/?#].*$/, "")
    .replace(/^.*@/, "")
    .replace(/:\d+$/, "")
    .replace(/^www\./, "")
    .replace(/\.+$/, "");
  if (
    !val ||
    /\s/.test(val) ||
    !val.includes(".") ||
    state.vaultDomains.includes(val)
  ) {
    return;
  }
  state.vaultDomains = [...state.vaultDomains, val];
  domainInput.value = "";
  await storage?.set({ vaultDomains: state.vaultDomains });
  render();
});

void init();
