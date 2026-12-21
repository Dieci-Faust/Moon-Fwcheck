self.onmessage = ({ data }) => {
  try {
    const payload = JSON.stringify(data);
    if (typeof payload !== "string") {
      throw new Error("请求或报告格式无效，请检查规则格式。");
    }
    const result = runBridge(payload);
    if (typeof result !== "string") {
      throw new Error("请求或报告格式无效，请检查规则格式。");
    }
    const maxBytes = 12 * 1024 * 1024;
    if (
      result.length > maxBytes ||
      (result.length > maxBytes / 3 && new TextEncoder().encode(result).byteLength > maxBytes)
    ) {
      throw new Error("报告过大，请缩小输入或改用命令行。");
    }
    const parsed = JSON.parse(result);
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      !(
        typeof parsed.error === "string" ||
        (parsed.report && typeof parsed.report === "object" && Array.isArray(parsed.tables))
      )
    ) {
      throw new Error("请求或报告格式无效，请检查规则格式。");
    }
    self.postMessage(parsed);
  } catch (error) {
    const message = error instanceof Error &&
      (error.message === "报告过大，请缩小输入或改用命令行。" ||
        error.message === "请求或报告格式无效，请检查规则格式。")
      ? error.message
      : "请求或报告格式无效，请检查规则格式。";
    self.postMessage({ error: message });
  }
};
