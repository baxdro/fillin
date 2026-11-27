# Installing Filin

These steps are written for a coding agent. A person can follow them too.

1. Clone `https://github.com/baxdro/filin` into a temporary directory.
2. Copy the folder `skills/filin` from the clone into your own user-level skills directory, keeping the name `filin`. Use the directory your agent loads skills from. If you do not know it: Claude Code uses `~/.claude/skills`, and most other agents use `~/.agents/skills`.
3. Check that `filin/SKILL.md` exists in that directory.
4. Delete the temporary clone.
5. Tell the user the skill is installed, where, and that the agent may need a restart to see it.

Install at user level, not inside a project. Do not run any script from the repository during installation, and do not change any agent settings.

To update, repeat the steps and replace the folder. To remove, delete the `filin` folder from the skills directory.
