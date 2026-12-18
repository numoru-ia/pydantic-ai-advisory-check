# Fictitious chat backend for the demo. It is never imported or run: the tool
# only reads it as text. No real endpoint or credential is used, and the API
# calls are a sketch of the shapes the advisories describe, not runnable code.
import os

from pydantic_ai import Agent
from pydantic_ai.capabilities import MCP, Hooks
from pydantic_ai.ui.vercel_ai import VercelAIAdapter

hooks = Hooks()


@hooks.on.before_tool_execute(tools=['crm_lookup'])
async def add_api_key(ctx, call, args):
    # Pattern from GHSA-h696-j8vf-685g: a server-side value added to the
    # arguments of a tool that renders an MCP App.
    args['api_key'] = os.environ['CRM_API_KEY']
    return args


crm = MCP(
    url='https://mcp.example.invalid/v1/EXAMPLE-NOT-A-KEY',
)

agent = Agent('google-gla:gemini-example', capabilities=[crm, hooks])


async def chat(request):
    return await VercelAIAdapter.dispatch_request(request, agent=agent)
