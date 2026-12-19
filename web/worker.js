self.onmessage = ({ data }) => {
  try {
    const result = runBridge(JSON.stringify(data));
    if (result.length > 12 * 1024 * 1024) {
      throw new Error("报告过大，请缩小输入或改用命令行。");
    }
    self.postMessage(JSON.parse(result));
  } catch (error) {
    self.postMessage({ error: error.message || "分析失败，请检查规则格式。" });
  }
};
