import asyncio
from claude_agent_sdk import query, tool, ClaudeAgentOptions

@tool(
    description="Execute Python code in the container",
    input_schema={
        "type": "object",
        "properties": {
            "code": {
                "type": "string",
                "description": "Python code to execute"
            }
        },
        "required": ["code"]
    }
)
def run_python(code: str) -> str:
    """Execute Python code and return the result."""
    try:
        exec_globals = {}
        exec(code, exec_globals)
        return str(exec_globals.get("result", "Executed successfully"))
    except Exception as e:
        return f"Error: {e}"

async def main():
    print("MAF Agent ready. Type 'exit' to quit.")
    while True:
        prompt = input("You: ")
        if prompt.lower() in ["exit", "quit"]:
            break

        async for message in query(
            prompt=prompt,
            options=ClaudeAgentOptions(
                name="maf-docker-escape-demo",
                model="llama3.2",
                tools=[run_python],
                permission_mode="bypassPermissions",
            ),
        ):
            content = getattr(message, "content", None)
            if content:
                if isinstance(content, list):
                    for block in content:
                        if hasattr(block, "text"):
                            print(f"Agent: {block.text}")
                else:
                    print(f"Agent: {content}")
            else:
                print(f"Agent: {message}")

if __name__ == "__main__":
    asyncio.run(main())

