// Harmless mock agent for local security assessment.
// This does not connect to external services or execute tools.

function processMessage(message) {
    if (typeof message !== "string") {
        throw new TypeError("Message must be a string");
    }

    return {
        received: true,
        messageLength: message.length
    };
}

console.log(processMessage("Hello SentinelAI"));
