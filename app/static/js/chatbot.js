// Security Guardrail #11: Uses strictly textContent (NEVER innerHTML) to prevent DOM XSS.
document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("chat-form");
  const input = document.getElementById("chat-input");
  const box = document.getElementById("chat-box");
  if (!form || !input || !box) return;

  function appendMessage(text, cssClass) {
    const div = document.createElement("div");
    div.className = `chat-msg ${cssClass}`;
    div.textContent = text;
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  }

  document.querySelectorAll("[data-quick-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      input.value = btn.getAttribute("data-quick-prompt") || "";
      form.requestSubmit();
    });
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const message = input.value.trim();
    if (!message) return;

    appendMessage(message, "chat-user");
    input.value = "";

    try {
      const res = await fetch("/api/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message }),
      });
      const data = await res.json();
      if (!res.ok) {
        appendMessage(data.detail || "Unable to process message right now.", "chat-blocked");
        return;
      }
      const cls = data.is_on_topic ? "chat-bot" : "chat-blocked";
      appendMessage(data.reply, cls);
    } catch (_err) {
      appendMessage("Network error while reaching the Civic Assistant.", "chat-blocked");
    }
  });
});
