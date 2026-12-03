/** Shared host translation, charged to both arms. Reject rather than silently drop unknown parts. */
export function openCodeToPi(messages: any[]) {
  const result: any[] = [];
  for (const message of messages) {
    if (!["user", "assistant", "tool"].includes(message.role)) throw new Error(`Unsupported host role: ${message.role}`);
    if (message.role === "tool") {
      for (const part of message.content) {
        if (part.type !== "tool-result") throw new Error(`Unsupported tool part: ${part.type}`);
        const value = part.result.value;
        const text = part.result.type === "content" ? value.map((p: any) => {
          if (p.type !== "text") throw new Error(`Unsupported tool output: ${p.type}`);
          return p.text;
        }).join("\n") : typeof value === "string" ? value : JSON.stringify(value);
        result.push({ role: "toolResult", toolCallId: part.id, toolName: part.name,
          content: [{ type: "text", text }], isError: part.result.type === "error", timestamp: 1 });
      }
      continue;
    }
    const content = message.content.map((part: any) => {
      if (part.type === "text") return { type: "text", text: part.text };
      if (part.type === "tool-call") return { type: "toolCall", id: part.id, name: part.name, arguments: part.input };
      throw new Error(`Unsupported host content part: ${part.type}`);
    });
    result.push({ role: message.role, content, timestamp: 1 });
  }
  return result;
}
