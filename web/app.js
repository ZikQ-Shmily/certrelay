"use strict";

const get = (id) => document.getElementById("cr-" + id);
const root = document.getElementById("certrelay-preview");
const navigation = root.querySelector(".cr-nav");
const issueForm = get("issue-form");
const nodeForm = get("node-form");
const loginForm = get("login-form");
const passwordForm = get("password-form");
const nodeFields = ["name", "host", "port", "username", "directory", "mode", "fingerprint"];
const namesOf = (certificate) => certificate.names.join(", ");
const currentVersion = (certificate) => certificate?.versions?.at(-1);
const modeNames = { files: "仅写入文件", nginx: "写入后重载 Nginx" };
const dateFormat = new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium", timeStyle: "short" });

let state = { cloudflare: {}, nodes: [], certificates: [], jobs: [] };
let page = "certificates";
let authenticated = false;
let timer;
let stateRequest = 0;
let stateApplied = 0;
let activeOperations = 0;
let existingCertificateID;
let selectedCertificateID;
let selectedVersionNumber;
let editingNodeID;
let removingNodeID;
let nodeMaintenanceRunning = false;
let savingNodeOrder = false;
let nodeDrag;
let nodeChecks = new Map();
let issueTargets = new Set();

function feedback(element, text = "", isError = false) {
  element.textContent = text;
  element.dataset.error = String(isError);
  element.hidden = !text;
}

function formatDate(value) {
  const time = new Date(value);
  return value && !Number.isNaN(time.getTime()) ? dateFormat.format(time) : "—";
}

function getCertificate(id) {
  return state.certificates.find((certificate) => certificate.id === id);
}

function getNode(id) {
  return state.nodes.find((node) => node.id === id);
}

function nodePath(id) {
  return "/api/nodes/" + encodeURIComponent(id);
}

function certificatePath(id) {
  return "/api/certificates/" + encodeURIComponent(id);
}

function showLogin(message = "", isError = false) {
  authenticated = false;
  stateApplied = ++stateRequest;
  state = { cloudflare: {}, nodes: [], certificates: [], jobs: [] };
  clearTimeout(timer);
  existingCertificateID = undefined;
  selectedCertificateID = undefined;
  selectedVersionNumber = undefined;
  editingNodeID = undefined;
  removingNodeID = undefined;
  issueTargets = new Set();
  get("init-message").hidden = true;
  root.hidden = true;
  get("login").hidden = false;
  loginForm.elements.namedItem("password").value = "";
  passwordForm.reset();
  issueForm.reset();
  nodeForm.reset();
  clearNodeDrag();
  nodeChecks = new Map();
  for (const name of ["node-list", "cert-list", "target-options", "result-rows", "history-certificate", "history-version", "jobs"]) {
    get(name).replaceChildren();
  }
  clearNodeMaintenanceResults();
  feedback(get("node-feedback"));
  feedback(get("login-feedback"), message, isError);
}

async function request(path, method = "GET", body) {
  const options = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  let data = {};
  try {
    data = await response.json();
  } catch (error) {
    if (response.ok && response.status !== 204) throw error;
  }
  if (!response.ok) {
    if (response.status === 401 && !["/api/login", "/api/password", "/api/session"].includes(path)) {
      showLogin("登录已失效，请重新登录。", true);
    }
    throw new Error(data.error || "请求失败（" + response.status + "）");
  }
  return data;
}

async function action(button, work, output = get("global")) {
  if (button?.disabled) return;
  if (button) button.disabled = true;
  activeOperations++;
  try {
    feedback(output);
    await work();
  } catch (error) {
    feedback(output, error.message || "操作失败，请稍后再试。", true);
  } finally {
    activeOperations--;
    if (button) button.disabled = false;
    if (button === get("submit")) updateIssueForm();
  }
}

function scheduleRefresh() {
  clearTimeout(timer);
  if (!authenticated) return;
  const working = state.jobs.some((job) => job.status === "running");
  timer = setTimeout(async () => {
    try {
      if (!activeOperations) await refreshState();
    } catch (error) {
      if (authenticated) feedback(get("global"), error.message, true);
    } finally {
      scheduleRefresh();
    }
  }, working ? 2000 : 12000);
}

async function refreshState() {
  const sequence = ++stateRequest;
  const data = await request("/api/state");
  if (!authenticated || sequence < stateApplied) return;
  stateApplied = sequence;
  const previous = state;
  state = {
    cloudflare: data.cloudflare || {},
    sshPublicKey: data.sshPublicKey || "",
    nodes: data.nodes || [],
    certificates: data.certificates || [],
    jobs: data.jobs || []
  };
  const relevant = {
    certificates: ["certificates"],
    nodes: ["nodes", "sshPublicKey"],
    deploy: ["certificates", "nodes"],
    jobs: ["jobs", "certificates"],
    issue: ["nodes", "cloudflare"],
    cloudflare: ["cloudflare"]
  };
  const changed = (field) => JSON.stringify(state[field]) !== JSON.stringify(previous[field]);
  if (relevant[page]?.some(changed)) renderPage();
  scheduleRefresh();
}

async function showConsole(session) {
  authenticated = true;
  get("account-name").textContent = session.email || "";
  get("login").hidden = true;
  get("init-message").hidden = true;
  root.hidden = false;
  closeNodeEditor();
  setIssueMode();
  choosePage("certificates");
  await refreshState();
}

function choosePage(view) {
  page = view;
  for (const section of root.querySelectorAll("[data-page]")) {
    section.hidden = section.dataset.page !== view;
  }
  for (const button of navigation.querySelectorAll("[data-view]")) {
    button.setAttribute("aria-pressed", String(button.dataset.view === view));
  }
  if (view === "cloudflare") {
    get("zone").value = state.cloudflare.zone || "";
    get("timeout").value = state.cloudflare.timeout || 120;
    resetCFCheck();
  }
  feedback(get("global"));
  renderPage();
}

function renderPage() {
  if (page === "certificates") renderCertificates();
  if (page === "nodes" && nodeForm.hidden) renderNodes();
  if (page === "deploy") renderRelease();
  if (page === "jobs") renderJobs();
  if (page === "issue") renderTargets();
  if (page === "cloudflare") renderCloudflare();
}

function renderJobs() {
  const labels = { running: "进行中", success: "已完成", failed: "失败" };
  const rows = state.jobs.map((job) => {
    const item = document.createElement("article");
    item.className = "cr-job";
    const heading = document.createElement("div");
    heading.className = "cr-job-heading";
    const title = document.createElement("h3");
    title.textContent = job.kind;
    const time = document.createElement("time");
    time.className = "cr-meta";
    time.dateTime = job.createdAt;
    time.textContent = formatDate(job.createdAt);
    heading.append(title, makeBadge(labels[job.status] || job.status, job.status === "failed" ? "warn" : "ok"), time);
    item.append(heading);
    if (job.message) {
      const detail = document.createElement("p");
      detail.textContent = job.message;
      item.append(detail);
    }
    if (currentVersion(getCertificate(job.certificateId))) {
      const view = document.createElement("button");
      view.type = "button";
      view.className = "cr-text-button";
      view.textContent = "查看版本记录";
      view.addEventListener("click", () => showRelease(job.certificateId));
      item.append(view);
    }
    return item;
  });
  renderList(get("jobs"), rows, "暂无操作日志。");
}

function makeBadge(value, mood) {
  const badge = document.createElement("span");
  setBadge(badge, value, mood);
  return badge;
}

function setBadge(element, value, mood) {
  element.className = "cr-status" + (mood ? " cr-" + mood : "");
  element.textContent = value;
}

function cloneTemplate(id) {
  return get(id).content.firstElementChild.cloneNode(true);
}

function renderList(container, rows, emptyText) {
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "cr-meta";
    empty.textContent = emptyText;
    rows.push(empty);
  }
  container.replaceChildren(...rows);
}

function deploymentCount(version) {
  const results = version?.results || [];
  return results.filter((result) => result.status === "deployed").length + " / " + results.length + " 台已部署";
}

function renderCertificates() {
  const filter = get("cert-filters").querySelector(":checked").value;
  const certificates = state.certificates.filter((certificate) =>
    filter === "all" || certificate.renew === (filter === "auto"));
  const rows = certificates.map((certificate) => {
    const card = cloneTemplate("cert-template");
    const field = (name) => card.querySelector("[data-" + name + "]");
    const version = currentVersion(certificate);
    const lastRenewal = certificate.versions.slice().reverse().find((item) => item.event !== "首次签发");
    field("names").textContent = namesOf(certificate);
    field("expiry").textContent = formatDate(version?.expiresAt);
    field("renewal").textContent = lastRenewal
      ? lastRenewal.event + " · " + formatDate(lastRenewal.issuedAt) : "尚未续期";
    field("deployed").textContent = !version ? "等待签发" : "v" + version.version + " · " +
      (version.results?.length ? deploymentCount(version) : "未分发");

    const policy = field("policy");
    policy.checked = certificate.renew;
    policy.dataset.policy = certificate.id;
    policy.setAttribute("aria-label", namesOf(certificate) + " 自动续期");
    policy.addEventListener("change", () => action(policy, async () => {
      try {
        await request(certificatePath(certificate.id), "PATCH", { renew: policy.checked });
      } catch (error) {
        policy.checked = certificate.renew;
        throw error;
      }
      await refreshState();
      feedback(get("certs-feedback"), policy.checked ? "已开启自动续期。" : "已切换为手动续期。");
      (Array.from(get("cert-list").querySelectorAll("[data-policy]")).find((input) => input.dataset.policy === certificate.id)
        || get("cert-filters").querySelector(":checked")).focus();
    }, get("certs-feedback")));

    field("records").disabled = !version;
    field("records").addEventListener("click", () => showRelease(certificate.id));
    field("distribute").disabled = !version;
    field("distribute").addEventListener("click", () => openDistribution(certificate));
    const renew = field("renew-now");
    renew.disabled = !version;
    renew.addEventListener("click", () => action(renew, async () => {
      await request(certificatePath(certificate.id) + "/renew", "POST", {});
      await refreshState();
      feedback(get("certs-feedback"), "续期任务已提交，可在操作日志查看进度。");
    }, get("certs-feedback")));
    return card;
  });
  renderList(get("cert-list"), rows, filter === "all" ? "暂无证书。可申请一张新证书。" : "暂无符合此续期策略的证书。");
}

function nodeAddress(node) {
  const host = node.host.includes(":") && !node.host.startsWith("[") ? "[" + node.host + "]" : node.host;
  return node.username + "@" + host + ":" + node.port;
}

function nodeAvailable(node) {
  return Boolean(node?.enabled && node?.check?.ok);
}

function renderNodes() {
  clearNodeDrag();
  const rows = state.nodes.map((node) => {
    const card = cloneTemplate("node-template");
    const field = (name) => card.querySelector("[data-" + name + "]");
    card.dataset.nodeId = node.id;
    const drag = field("node-drag");
    drag.setAttribute("aria-label", "调整「" + node.name + "」的顺序，可用上下方向键");
    drag.disabled = state.nodes.length < 2;
    drag.addEventListener("pointerdown", (event) => startNodeDrag(event, card));
    drag.addEventListener("pointermove", updateNodeDrag);
    drag.addEventListener("pointerup", finishNodeDrag);
    drag.addEventListener("lostpointercapture", clearNodeDrag);
    drag.addEventListener("keydown", (event) => moveNodeByKey(event, node.id));
    field("node-name").textContent = node.name;
    setBadge(field("node-enabled"), node.enabled ? "已启用" : "已停用", node.enabled ? "" : "warn");
    field("node-address").textContent = nodeAddress(node);
    field("node-directory").textContent = node.directory;
    field("node-mode").textContent = modeNames[node.mode];
    field("edit").addEventListener("click", () => openNodeEditor(node.id));
    field("delete-node").addEventListener("click", () => removePrompt(node));
    const toggle = field("toggle-node");
    toggle.textContent = node.enabled ? "停用" : "启用";
    toggle.addEventListener("click", () => action(toggle, async () => {
      await request(nodePath(node.id), "PUT", { ...nodePayload(node), enabled: !node.enabled });
      await refreshState();
      feedback(get("node-feedback"), node.name + (node.enabled ? " 已停用。" : " 已启用。"));
    }, get("node-feedback")));
    field("test-node").addEventListener("click", () => runNodeChecks([node]));
    renderNodeCheck(card, node);
    return card;
  });
  renderList(get("node-list"), rows, "暂无节点。新增节点后即可配置 SSH 免密分发。");
  renderNodeToolbar();
}

function renderNodeCheck(card, node) {
  const activity = nodeChecks.get(node.id);
  const busy = activity?.phase === "waiting" || activity?.phase === "running";
  const result = activity?.result || node.check;
  const checkedAt = result?.at || node.check?.at;
  const badge = card.querySelector("[data-node-tested]");
  const phaseLabel = activity?.phase === "running" ? "检测中" : "等待检测";
  const resultLabel = result ? result.ok ? "连接可用" : "检测未通过" : "待检测";
  setBadge(badge, busy ? phaseLabel : resultLabel, busy || !result ? "" : result.ok ? "ok" : "warn");
  badge.dataset.checkPhase = activity?.phase || "";
  card.querySelector("[data-node-last-check]").textContent = checkedAt ? "上次检测 " + formatDate(checkedAt) : "尚未检测";
  feedback(card.querySelector("[data-node-check-detail]"), busy ? "" : result?.message, !result?.ok);
  card.querySelector("[data-test-node]").disabled = busy;
}

function refreshNodeCheckCard(id) {
  const card = get("node-list").querySelector('[data-node-id="' + CSS.escape(id) + '"]');
  const node = getNode(id);
  if (card && node) renderNodeCheck(card, node);
}

function enabledNodes() {
  return state.nodes.filter((node) => node.enabled);
}

function nginxNodes() {
  return enabledNodes().filter((node) => node.mode === "nginx");
}

function renderNodeToolbar() {
  const busy = nodeMaintenanceRunning || savingNodeOrder;
  get("node-toolbar").hidden = !nodeForm.hidden;
  const checking = Array.from(nodeChecks.values()).some((check) => check.phase !== "done");
  get("node-check-all").disabled = busy || checking || !enabledNodes().length;
  get("node-reload-all").hidden = !nginxNodes().length;
  get("node-reload-all").disabled = busy;
  get("node-add").disabled = busy;
  for (const controls of get("node-list").querySelectorAll("[data-node-drag], .cr-node-buttons")) {
    controls.inert = busy;
  }
}

function startNodeDrag(event, card) {
  if (!event.isPrimary || event.button !== 0 || nodeDrag || nodeMaintenanceRunning || savingNodeOrder) return;
  closeRemoval();
  event.currentTarget.setPointerCapture(event.pointerId);
  nodeDrag = { pointer: event.pointerId, startY: event.clientY, source: card };
}

function updateNodeDrag(event) {
  if (event.pointerId !== nodeDrag?.pointer) return;
  const drag = nodeDrag;
  if (!drag.source.hasAttribute("data-dragging") && Math.abs(event.clientY - drag.startY) < 5) return;
  drag.source.setAttribute("data-dragging", "");
  if (event.clientY < 45) window.scrollBy(0, -12);
  if (event.clientY > window.innerHeight - 45) window.scrollBy(0, 12);
  const target = document.elementFromPoint(event.clientX, event.clientY)?.closest("[data-node-id]");
  drag.target?.removeAttribute("data-drop-position");
  drag.target = target !== drag.source ? target : undefined;
  if (!drag.target) return;
  const bounds = target.getBoundingClientRect();
  drag.after = event.clientY >= bounds.top + bounds.height / 2;
  target.dataset.dropPosition = drag.after ? "after" : "before";
}

function clearNodeDrag() {
  nodeDrag?.source.removeAttribute("data-dragging");
  nodeDrag?.target?.removeAttribute("data-drop-position");
  nodeDrag = undefined;
}

function finishNodeDrag(event) {
  if (event.pointerId !== nodeDrag?.pointer) return;
  const { source, target, after } = nodeDrag;
  clearNodeDrag();
  if (target) moveNode(source.dataset.nodeId, target.dataset.nodeId, after);
}

function moveNodeByKey(event, id) {
  if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
  event.preventDefault();
  const down = event.key === "ArrowDown";
  const index = state.nodes.findIndex((node) => node.id === id);
  const target = state.nodes[index + (down ? 1 : -1)];
  if (target) moveNode(id, target.id, down);
}

async function moveNode(id, target, after) {
  if (savingNodeOrder || nodeMaintenanceRunning) return;
  const previous = state.nodes.map((node) => node.id);
  const ids = previous.filter((nodeID) => nodeID !== id);
  const position = ids.indexOf(target);
  if (position < 0 || !previous.includes(id)) return;
  ids.splice(position + (after ? 1 : 0), 0, id);
  if (ids.every((nodeID, index) => nodeID === previous[index])) return;

  const output = get("node-feedback");
  await action(null, async () => {
    savingNodeOrder = true;
    closeRemoval();
    renderNodeToolbar();
    try {
      feedback(output, "正在保存节点顺序…");
      await request("/api/nodes/order", "PUT", { ids });
      await refreshState();
      feedback(output, "节点顺序已保存。");
    } finally {
      savingNodeOrder = false;
      renderNodeToolbar();
      if (authenticated && page === "nodes") {
        const cards = Array.from(get("node-list").querySelectorAll("[data-node-id]"));
        cards.find((card) => card.dataset.nodeId === id)?.querySelector("[data-node-drag]").focus({ preventScroll: true });
      }
    }
  }, output);
}

function clearNodeMaintenanceResults() {
  const list = get("node-maintenance-results");
  list.replaceChildren();
  list.hidden = true;
}

async function runNodeChecks(nodes, batch = false) {
  if (nodeMaintenanceRunning || savingNodeOrder || !nodes.length) return;
  if (nodes.some((node) => nodeChecks.has(node.id) && nodeChecks.get(node.id).phase !== "done")) return;
  const checks = nodeChecks;
  const output = get("node-feedback");
  await action(null, async () => {
    if (batch) {
      clearNodeDrag();
      clearNodeMaintenanceResults();
      closeRemoval();
      nodeMaintenanceRunning = true;
      feedback(output, "正在检测 " + nodes.length + " 个节点…");
    }
    const entries = nodes.map((node) => {
      const entry = { id: node.id, phase: "waiting" };
      checks.set(node.id, entry);
      refreshNodeCheckCard(node.id);
      return entry;
    });
    renderNodeToolbar();
    let succeeded = 0;
    let completed = 0;
    const check = async (entry) => {
      entry.phase = "running";
      refreshNodeCheckCard(entry.id);
      try {
        entry.result = await request(nodePath(entry.id) + "/check", "POST", {});
      } catch (error) {
        entry.result = { ok: false, message: error.message };
      }
      entry.phase = "done";
      if (nodeChecks !== checks || checks.get(entry.id) !== entry) return;
      if (entry.result.ok) succeeded++;
      completed++;
      refreshNodeCheckCard(entry.id);
      if (batch && completed < entries.length) {
        feedback(output, "正在检测节点，已完成 " + completed + " / " + entries.length + "。");
      }
    };
    try {
      const concurrency = 4;
      for (let start = 0; start < entries.length && nodeChecks === checks; start += concurrency) {
        await Promise.all(entries.slice(start, start + concurrency).map(check));
      }
      if (nodeChecks !== checks) return;
      if (batch) {
        const failed = nodes.length - succeeded;
        feedback(output, "连接检测完成，" + succeeded + " 个成功，" + failed + " 个失败。", failed > 0);
      }
      await refreshState();
      if (nodeChecks !== checks) return;
      for (const entry of entries) {
        if (!entry.result.at || checks.get(entry.id) !== entry) continue;
        checks.delete(entry.id);
        refreshNodeCheckCard(entry.id);
      }
    } finally {
      if (batch) nodeMaintenanceRunning = false;
      renderNodeToolbar();
    }
  }, output);
}

async function runNodeReloads(nodes) {
  if (nodeMaintenanceRunning || savingNodeOrder || !nodes.length) return;
  clearNodeDrag();
  const list = get("node-maintenance-results");
  const output = get("node-feedback");
  await action(null, async () => {
    nodeMaintenanceRunning = true;
    renderNodeToolbar();
    closeRemoval();
    try {
      const entries = nodes.map((node) => {
        const row = document.createElement("li");
        const name = document.createElement("strong");
        name.textContent = node.name;
        const badge = makeBadge("等待处理");
        const detail = document.createElement("span");
        detail.className = "cr-meta";
        row.append(name, badge, detail);
        return { node, row, badge, detail };
      });
      list.replaceChildren(...entries.map((entry) => entry.row));
      list.hidden = false;
      feedback(output, "正在对 " + nodes.length + " 个节点执行 Nginx 重载…");
      let succeeded = 0;
      const run = async ({ node, row, badge, detail }) => {
        if (!list.contains(row)) return;
        setBadge(badge, "进行中");
        try {
          const result = await request(nodePath(node.id) + "/reload", "POST", {});
          if (result.ok) succeeded++;
          setBadge(badge, result.ok ? "成功" : "失败", result.ok ? "ok" : "warn");
          detail.textContent = result.message;
        } catch (error) {
          setBadge(badge, "失败", "warn");
          detail.textContent = error.message;
        }
      };
      for (const entry of entries) {
        if (!list.contains(entry.row)) return;
        await run(entry);
      }
      if (!list.contains(entries[0].row)) return;
      const failed = nodes.length - succeeded;
      feedback(output, "Nginx 重载完成，" + succeeded + " 个成功，" + failed + " 个失败。", failed > 0);
    } finally {
      nodeMaintenanceRunning = false;
      renderNodeToolbar();
    }
  }, output);
}

function nodePayload(node) {
  return Object.fromEntries(nodeFields.map((field) => [field, node[field]]));
}

function openNodeEditor(id) {
  closeRemoval();
  editingNodeID = id;
  nodeForm.reset();
  const node = getNode(id);
  if (node) {
    for (const field of nodeFields) {
      nodeForm.elements.namedItem(field).value = node[field];
    }
  }
  get("node-title").textContent = node ? "编辑节点" : "新增节点";
  get("node-list").hidden = true;
  nodeForm.hidden = false;
  renderNodeToolbar();
  clearNodeMaintenanceResults();
  feedback(get("node-feedback"));
  get("ssh-public-key").textContent = state.sshPublicKey || "管理机公钥尚未配置";
  get("copy-ssh").disabled = !state.sshPublicKey || !navigator.clipboard;
  feedback(get("node-check"), node?.check?.message, node?.check?.ok === false);
  nodeForm.elements.namedItem("name").focus();
}

function closeNodeEditor() {
  editingNodeID = undefined;
  get("node-list").hidden = false;
  nodeForm.hidden = true;
  renderNodeToolbar();
  get("node-title").textContent = "节点管理";
  closeRemoval();
}

function removePrompt(node) {
  removingNodeID = node.id;
  const count = state.certificates.filter((certificate) => certificate.targets?.includes(node.id)).length;
  get("node-removal-text").textContent = "删除「" + node.name + "」后，" +
    (count ? count + " 张相关证书将跳过此节点。" : "此节点将从分发目标移除。") + "历史分发记录仍可查看。";
  get("node-removal").hidden = false;
  get("node-keep").focus();
}

function closeRemoval() {
  removingNodeID = undefined;
  get("node-removal").hidden = true;
}

function readNodeDraft() {
  const fields = new FormData(nodeForm);
  const draft = Object.fromEntries(nodeFields.map((field) => [field, fields.get(field).trim()]));
  draft.port = Number(draft.port);
  return draft;
}

function nodeFormAction(button, work) {
  return action(button, async () => {
    const controls = Array.from(nodeForm.elements).filter((control) => !control.disabled);
    for (const control of controls) control.disabled = true;
    try {
      await work();
    } finally {
      for (const control of controls) control.disabled = false;
    }
  }, get("node-check"));
}

async function checkNodeConnection(output, id, draft = {}) {
  const path = id ? nodePath(id) + "/check" : "/api/nodes/check";
  try {
    const result = await request(path, "POST", draft);
    feedback(output, result.message || (result.ok ? "SSH 连接检测通过。" : "SSH 连接检测未通过。"), !result.ok);
  } finally {
    if (id) await refreshState();
  }
}

function selectedTargets() {
  return Array.from(issueForm.querySelectorAll("[name=cr-target]:checked:not(:disabled)"), (input) => input.value);
}

function renderTargets() {
  const rows = state.nodes.map((node) => {
    const row = cloneTemplate("target-template");
    const input = row.querySelector("input");
    const available = nodeAvailable(node);
    input.value = node.id;
    input.disabled = !available;
    input.checked = available && issueTargets.has(node.id);
    row.querySelector("strong").textContent = node.name;
    row.querySelector("small").textContent = modeNames[node.mode];
    setBadge(row.querySelector(".cr-status"), available ? "免密可用" : node.enabled ? "待通过检测" : "已停用",
      available ? "ok" : "warn");
    return row;
  });
  renderList(get("target-options"), rows, "暂无节点。可以先申请证书，稍后再分发。");
  updateIssueForm();
}

function normalizedDomain(value) {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

function wildcardSelected() {
  return issueForm.querySelector("[name=cr-type]:checked").value === "wildcard";
}

function updateIssueForm() {
  const deploying = Boolean(existingCertificateID);
  const wildcard = wildcardSelected();
  const domain = normalizedDomain(get("domain").value);
  const zone = state.cloudflare.zone;
  const mismatch = Boolean(domain && zone && domain !== zone && !domain.endsWith("." + zone));
  get("domain-label").textContent = wildcard ? "基础域名" : "域名";
  get("wildcard-prefix").hidden = !wildcard;
  get("root-option").hidden = !wildcard;
  get("covered").textContent = !domain ? "—" : wildcard
    ? "*." + domain + (get("include-root").checked ? ", " + domain : "") : domain;
  get("dns-zone").textContent = !state.cloudflare.configured ? "请先保存 Cloudflare 区域并配置 API Token"
    : mismatch ? "当前区域 " + zone + " 未覆盖此域名" : "区域 " + zone;
  get("dns-zone").dataset.error = String(mismatch || !state.cloudflare.configured);
  get("submit").disabled = deploying ? !selectedTargets().length : mismatch || !state.cloudflare.configured;
  get("submit").textContent = deploying ? "分发证书" : selectedTargets().length ? "申请并分发" : "申请证书";
  const title = issueForm.closest("section").querySelector(".cr-title .cr-meta");
  title.textContent = state.cloudflare.staging ? "Let’s Encrypt 测试环境 · Cloudflare DNS-01" : "Let’s Encrypt · Cloudflare DNS-01";
}

function setIssueMode(certificate) {
  existingCertificateID = certificate?.id;
  issueTargets = new Set(certificate?.targets || []);
  const distributing = Boolean(certificate);
  get("issue-title").textContent = distributing ? "分发已有证书" : "申请证书";
  get("scope").hidden = distributing;
  get("existing").hidden = !distributing;
  get("dns-summary").hidden = distributing;
  get("renew-option").hidden = distributing;
  get("existing-names").textContent = distributing ? namesOf(certificate) : "";
  get("existing-version").textContent = distributing ? "证书版本 v" + currentVersion(certificate).version : "";
  get("domain").disabled = distributing;
  feedback(get("issue-feedback"));
}

function openDistribution(certificate) {
  setIssueMode(certificate);
  choosePage("issue");
}

function showRelease(id) {
  selectedCertificateID = id;
  selectedVersionNumber = undefined;
  choosePage("deploy");
}

function updateOptions(select, options, value) {
  const before = Array.from(select.options, (option) => [option.text, option.value]);
  if (JSON.stringify(before) !== JSON.stringify(options.map(([label, key]) => [label, String(key)]))) {
    select.replaceChildren(...options.map(([label, key]) => new Option(label, key)));
  }
  select.value = value;
}

function renderRelease() {
  const available = state.certificates.filter((certificate) => currentVersion(certificate));
  const selected = available.find((certificate) => certificate.id === selectedCertificateID) || available[0];
  get("history-fields").hidden = !selected;
  get("release-panel").hidden = !selected;
  if (!selected) {
    feedback(get("release-feedback"), "暂无证书版本或分发记录。");
    return;
  }
  if (get("release-feedback").dataset.error !== "true") feedback(get("release-feedback"));
  selectedCertificateID = selected.id;
  const latest = currentVersion(selected);
  const version = selected.versions.find((item) => item.version === selectedVersionNumber) || latest;
  const isLatest = version === latest;
  updateOptions(get("history-certificate"), available.map((certificate) => [namesOf(certificate), certificate.id]), selected.id);
  updateOptions(get("history-version"), selected.versions.slice().reverse().map((item) => ["v" + item.version + " · " + item.event, item.version]), version.version);
  get("version").textContent = "证书版本 v" + version.version;
  get("release-domain").textContent = namesOf(selected);
  get("release-event").textContent = version.event + " · " + formatDate(version.issuedAt);
  get("renew-status").textContent = selected.renew ? "已启用自动续期" : "手动续期";
  get("deploy-total").textContent = version.results?.length ? deploymentCount(version) : "尚未分发";
  get("deploy-existing").hidden = !isLatest;
  const statuses = { deployed: "已部署", failed: "失败", skipped: "已跳过", pending: "待处理" };
  const rows = (version.results || []).map((result) => {
    const row = document.createElement("div");
    row.className = "cr-result-row";
    const description = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = result.name || result.node;
    const address = document.createElement("small");
    address.textContent = result.address;
    const detail = document.createElement("small");
    detail.textContent = result.detail;
    description.append(name, address, detail);
    const controls = document.createElement("div");
    controls.className = "cr-result-actions";
    controls.append(makeBadge(statuses[result.status] || result.status, result.status === "deployed" ? "ok" : "warn"));
    if (isLatest && ["failed", "skipped"].includes(result.status) && nodeAvailable(getNode(result.node))) {
      const retry = document.createElement("button");
      retry.type = "button";
      retry.className = "cr-text-button";
      retry.textContent = "重试当前版本";
      retry.addEventListener("click", () => action(retry, async () => {
        await request(certificatePath(selected.id) + "/deploy", "POST", { targets: [result.node] });
        await refreshState();
        feedback(get("release-feedback"), "分发任务已提交，可在操作日志查看进度。");
      }, get("release-feedback")));
      controls.append(retry);
    }
    row.append(description, controls);
    return row;
  });
  get("result-rows").replaceChildren(...rows);
}

function resetCFCheck() {
  setBadge(get("cf-token-result"), "待检测");
  setBadge(get("cf-zone-result"), "待检测");
  feedback(get("cf-feedback"));
}

function renderCloudflare() {
  const configured = state.cloudflare.tokenConfigured;
  setBadge(get("cf-config-status"), configured ? "已配置" : "未配置", configured ? "ok" : "warn");
  get("cf-test").disabled = !configured;
}

root.addEventListener("click", (event) => {
  const view = event.target.closest("button[data-view]")?.dataset.view;
  if (!view) return;
  if (view === "issue") setIssueMode();
  choosePage(view);
});
get("cert-filters").addEventListener("change", renderCertificates);
get("history-certificate").addEventListener("change", (event) => showRelease(event.target.value));
get("history-version").addEventListener("change", (event) => {
  selectedVersionNumber = Number(event.target.value);
  renderRelease();
});
get("deploy-existing").addEventListener("click", () => openDistribution(getCertificate(selectedCertificateID)));

issueForm.addEventListener("input", (event) => {
  if (event.target.name === "cr-target") issueTargets = new Set(selectedTargets());
  updateIssueForm();
});
issueForm.addEventListener("submit", (event) => {
  event.preventDefault();
  action(get("submit"), async () => {
    const targets = selectedTargets();
    const deploying = existingCertificateID;
    const result = deploying ? await request(certificatePath(deploying) + "/deploy", "POST", { targets })
      : await request("/api/certificates", "POST", {
        domain: normalizedDomain(get("domain").value),
        wildcard: wildcardSelected(),
        includeRoot: wildcardSelected() && get("include-root").checked,
        renew: get("renew").checked,
        targets
      });
    await refreshState();
    if (deploying || getCertificate(result.certificateId)) {
      showRelease(deploying || result.certificateId);
      if (deploying) feedback(get("release-feedback"), "分发任务已提交，可在操作日志查看进度。");
    } else {
      feedback(get("issue-feedback"), "签发任务已提交，可在操作日志查看进度。");
    }
  }, get("issue-feedback"));
});

get("node-add").addEventListener("click", () => openNodeEditor());
get("node-check-all").addEventListener("click", () => runNodeChecks(enabledNodes(), true));
get("node-reload-all").addEventListener("click", () => runNodeReloads(nginxNodes()));
get("node-cancel").addEventListener("click", () => {
  closeNodeEditor();
  renderNodes();
  get("node-add").focus();
});
get("node-keep").addEventListener("click", closeRemoval);
get("node-confirm").addEventListener("click", () => action(get("node-confirm"), async () => {
  if (!removingNodeID) return;
  const node = getNode(removingNodeID);
  await request(nodePath(removingNodeID), "DELETE", {});
  nodeChecks.delete(node.id);
  closeRemoval();
  await refreshState();
  feedback(get("node-feedback"), node.name + " 已删除。");
  get("node-add").focus();
}, get("node-feedback")));
get("copy-ssh").addEventListener("click", () => action(get("copy-ssh"), async () => {
  await navigator.clipboard.writeText(state.sshPublicKey);
  feedback(get("node-check"), "管理机公钥已复制。");
}, get("node-check")));
nodeForm.addEventListener("input", () => feedback(get("node-check")));
get("node-test").addEventListener("click", () => {
  if (!nodeForm.reportValidity()) return;
  const draft = readNodeDraft();
  const saved = getNode(editingNodeID);
  const unchanged = saved && nodeFields.every((field) => field === "name" || draft[field] === saved[field]);
  const output = get("node-check");
  nodeFormAction(get("node-test"), async () => {
    feedback(output, "正在检测 SSH 连接…");
    if (unchanged) await checkNodeConnection(output, saved.id);
    else await checkNodeConnection(output, undefined, draft);
  });
});
nodeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (get("node-save").disabled) return;
  const draft = readNodeDraft();
  nodeFormAction(get("node-save"), async () => {
    feedback(get("node-check"), "正在保存节点…");
    await request(editingNodeID ? nodePath(editingNodeID) : "/api/nodes", editingNodeID ? "PUT" : "POST", draft);
    nodeChecks.delete(editingNodeID);
    closeNodeEditor();
    await refreshState();
    feedback(get("node-feedback"), draft.name + " 已保存。");
    get("node-add").focus();
  });
});

get("cloudflare-form").addEventListener("input", resetCFCheck);
get("cloudflare-form").addEventListener("submit", (event) => {
  event.preventDefault();
  action(get("cf-save"), async () => {
    await request("/api/cloudflare", "PUT", {
      zone: normalizedDomain(get("zone").value),
      timeout: get("timeout").valueAsNumber
    });
    await refreshState();
    feedback(get("cf-feedback"), "Cloudflare DNS 设置已保存。");
  }, get("cf-feedback"));
});
get("cf-test").addEventListener("click", () => {
  if (!get("zone").reportValidity()) return;
  action(get("cf-test"), async () => {
    const test = await request("/api/cloudflare/check", "POST", { zone: normalizedDomain(get("zone").value) });
    setBadge(get("cf-token-result"), test.ok ? "可用" : "待确认", test.ok ? "ok" : "warn");
    setBadge(get("cf-zone-result"), test.ok ? "可读取" : "待确认", test.ok ? "ok" : "warn");
    feedback(get("cf-feedback"), test.message || "连接检测完成。", !test.ok);
  }, get("cf-feedback"));
});

loginForm.addEventListener("submit", (event) => {
  event.preventDefault();
  action(loginForm.querySelector("button"), async () => {
    const { email, password } = Object.fromEntries(new FormData(loginForm));
    try {
      await request("/api/login", "POST", { email: email.trim(), password });
      const session = await request("/api/session");
      if (!session.authenticated) throw new Error("无法建立会话，请重新登录。");
      await showConsole(session);
    } finally {
      loginForm.elements.namedItem("password").value = "";
    }
  }, get("login-feedback"));
});
get("logout").addEventListener("click", () => action(get("logout"), async () => {
  await request("/api/logout", "POST", {});
  showLogin("已退出登录。");
}));
passwordForm.addEventListener("submit", (event) => {
  event.preventDefault();
  action(passwordForm.querySelector("button"), async () => {
    const { currentPassword, newPassword, confirmation } = Object.fromEntries(new FormData(passwordForm));
    if (newPassword !== confirmation) throw new Error("两次输入的新密码不一致。");
    await request("/api/password", "POST", { currentPassword, newPassword });
    showLogin("密码已修改，请使用新密码登录。");
  }, get("password-feedback"));
});

request("/api/session").then((session) => {
  if (session.authenticated) return showConsole(session);
  showLogin();
}).catch((error) => showLogin(error.message, true));
