# Assistant workflows

## ðŸ¤– Python, skills and MCP

The shared Python API is `attackforge_converters.service.convert_request`.
MCP adapters and skills call the same converter logic.

- [Python/MCP integration guide](agent-interfaces.md)
- [Request schema](../schemas/conversion-request.schema.json) Â· [Result schema](../schemas/conversion-result.schema.json)
- [MCP contracts](../schemas/mcp-tools.json)
- [Common converter workflow](../skills/tool2attackforge/SKILL.md)
- Source skills: [SpiderFoot](../skills/spiderfoot2attackforge/SKILL.md), [Burp](../skills/burp2attackforge/SKILL.md), [Prowler](../skills/prowler2attackforge/SKILL.md), [PingCastle](../skills/pingcastle2attackforge/SKILL.md), [BloodHound](../skills/bloodhound2attackforge/SKILL.md), [AzureHound](../skills/azurehound2attackforge/SKILL.md), [BloodBash](../skills/bloodbash2attackforge/SKILL.md)

The source tree contains eight skill definitions: one common workflow and one
for each converter. Install the desired skill folders through your agent's skill
installation process; copying documentation does not register an MCP server.
Release **1.3.2** includes all eight definitions in the source archive and a
dedicated `tool2attackforge-skills-1.3.2.zip` download on
[GitHub Releases](https://github.com/brokendata/tool2attackforge/releases/tag/v1.3.2).
Extract the skills ZIP and install the desired folders with your agent. The
wheel installs the converter commands; skill definitions are supplied separately.
The older 1.3.1 archives contain only the common and SpiderFoot skills.
All source workflows call the same shared Python API or MCP tool2attackforge tool;
their skill names do not imply additional MCP tools.

MCP host registration and skill installation are separate steps. No MCP server
or AttackForge import is deployed automatically.
