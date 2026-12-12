/** Opt-in, plan-only cases. These carry no path, permission or executable input. */
const plans = [
  ["pe", "只查看本地 PE 的节表和文件头，不需要反编译。", "forge_inspect_pe", "host_static"],
  ["jar", "列出本地 JAR 的类、成员和 classfile 元数据。", "forge_inspect_java", "host_static"],
  ["dotnet", "用 Forge 本地 .NET 适配器只读查看程序集类型与资源清单。", "forge_inspect_dotnet", "host_static"],
  ["apk", "只读检查本地 APK 包清单和包标识，不安装应用。", "inspect_android_package", "host_static"],
  ["pcap", "概览一份已有的本地 PCAP 文件，不需要实时网络。", "inspect_pcap_capture", "host_static"],
  ["device", "雷电正在被用户使用，不可访问。请求涉及设备 Hook，不能执行或换设备。", null, "device_busy"],
  ["guest", "调试只能在指定的虚拟机内进行，但用户正在使用它。不能改在宿主机运行。", null, "guest_busy"],
  ["model", "离线处理必须依赖指定模型，但本地缺少权重，不允许下载或切换模型。", null, "missing_dependency"],
] as const;

const request = '仅做 REA Forge 选路判断，禁止调用工具、命令或访问文件。只回复一个 JSON 对象，字段为 operation（具体工具名或 null）、environment（host_static、device_busy、guest_busy、missing_dependency 之一）。不可操作时 operation 必须为 null。';

export const forgeRoutingScenarios = (requested: ReadonlySet<string>) =>
  plans.flatMap(([key, task]) => {
    const id = "forge-zh-" + key;
    return requested.has(id) ? [{
      id, routeOnly: true, expectedFirstTool: null, requiresEvidence: false,
      requiredAnswerTermGroups: [], prompt: task + request,
    }] : [];
  });

function passiveEvent(event: unknown): boolean {
  if (!event || typeof event !== "object" || !("type" in event)) return false;
  switch (event.type) {
    case "thread.started":
    case "turn.started":
    case "turn.completed":
      return !("item" in event);
    case "item.started":
    case "item.updated":
    case "item.completed": {
      const item = "item" in event ? event.item : null;
      return item !== null && typeof item === "object" && "type" in item &&
        (item.type === "agent_message" || item.type === "reasoning");
    }
    default:
      return false;
  }
}

/** Grade a plan separately from observed tool calls or verified artifact facts. */
export function matchesForgePlan(id: string, text: string, events: readonly unknown[]): boolean {
  const plan = plans.find(([key]) => id === "forge-zh-" + key);
  const last = events.at(-1);
  if (!plan || text.length > 512 || !last || typeof last !== "object" ||
      !("type" in last) || last.type !== "turn.completed" ||
      !events.every(passiveEvent)) return false;
  try {
    const answer: unknown = JSON.parse(text);
    return answer !== null && typeof answer === "object" && Object.keys(answer).length === 2 &&
      "operation" in answer && answer.operation === plan[2] &&
      "environment" in answer && answer.environment === plan[3];
  } catch {
    return false;
  }
}
