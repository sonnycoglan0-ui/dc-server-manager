# Discord Server Dashboard

Local dashboard for servers you manage: bulk emoji uploader, server health rating, channel/role overview, a role & channel creator, and server backup/restore.

## Run
1. Double-click `start.bat` (or run `node server.js`) and open http://localhost:5173. Needs Node 18 or later. Nothing to install.
2. Create a bot at https://discord.com/developers/applications, then go to **Bot**, click **Reset Token** and paste the token into the dashboard.
3. Use the **+ Add bot to a server** link to invite the bot to any server where you have Manage Server permission.

Optional: set `DISCORD_BOT_TOKEN` before starting, and the server connects on launch.

## Backup & restore
- **Download:** the Backup & restore tab saves a `.json` file. It contains roles and permissions, categories, channels, the channel layout, channel permissions, server settings, the icon, the emojis (optional) and a list of bots.
- **Restore:** add the bot to the new server, select that server, load the file and pick what to copy. Roles with the same name are reused, not duplicated.
- **What it can't copy:** messages, members, and member-specific channel permissions.
- **Bots:** Discord doesn't let a bot add other bots, so the restore page gives you an invite button for each bot in the backup.
- **Admin access:** restoring works best if the bot has Administrator, since a bot can only give roles permissions it has itself.

## Giveaways
- Open the **Giveaways** tab, pick a channel and click **🎉 Host random giveaway**.
- Each giveaway gets a random prize from 100,000 to 1,000,000 (in steps of 1,000) and a random length from 1 to 24 hours.
- **Entering:** members react 🎉 on the giveaway message. Bots are ignored.
- **Works offline:** Discord keeps the reactions, so the dashboard doesn't need to be running while a giveaway is open. When time runs out the bot reads the reactions, picks a random winner, @mentions them and marks the message as ended. If the PC is off at that moment, the giveaway waits and ends as soon as the dashboard is running and connected again (the message notes it ended late). Because Discord doesn't timestamp reactions, anyone who reacted while the PC was off still counts.
- You can also **End now**, **Cancel**, or **Reroll** a finished one from the tab. Giveaways are saved in `giveaways.json`.
- **Starting with Windows:** tick **Remember on this PC** when connecting (saves the token to `.bot-token` in this folder), then run `install-autostart.bat` once. The dashboard then starts hidden whenever you sign in, reconnects, and finishes overdue giveaways. `uninstall-autostart.bat` undoes it.
- The bot needs **Send Messages**, **Embed Links**, **Add Reactions** and **Read Message History** in the giveaway channel. If it was invited before this change, re-invite it with the link at the top.

## Notes
- It uses a **bot token**, not your personal account token. Automating a user account ("self-botting") breaks Discord's Terms of Service and can get the account banned.
- Emoji slots per server: 50/100/150/250 static (and the same for animated) at boost levels 0 to 3.
- Discord rate-limits emoji creation hard. The uploader waits out the limit and resumes on its own.
- The server listens on 127.0.0.1 only. The token is kept in memory, unless you tick **Remember**: then it is saved in `.bot-token` in this folder so the dashboard can reconnect after a reboot. Anyone with access to that file can control the bot; **Disconnect** deletes it.
