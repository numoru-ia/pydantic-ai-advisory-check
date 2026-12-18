# Fictitious background agent with an explicit MCP id and no UI adapter.
from pydantic_ai import Agent
from pydantic_ai.capabilities import MCP

docs = MCP(url='https://mcp.example.invalid/docs', id='docs')
agent = Agent('openai:gpt-example', capabilities=[docs])
