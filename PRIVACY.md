# CMD-spy privacy policy

Last updated: December 31, 2026

CMD-spy keeps everything it records on your own computer. It has no accounts, analytics, ads or crash reporting, and it makes no internet connections of its own. The developer, Eabusham2, receives nothing from it.

## What CMD-spy records

CMD-spy logs each command window it watches, such as Command Prompt, PowerShell and script hosts. A log entry can contain:

- the full command line, and the scripts PowerShell ran when Windows logged them
- the program's name, location, digital signature and SHA-256 hash
- the Windows user name and session
- the programs that launched it and the programs it started
- the network addresses and ports those programs connected to
- times, how long the window was open, and its exit code
- related entries from the Windows event logs and Task Scheduler
- the risk verdict and the reasons for it

Command lines can include personal information such as file names, and sometimes passwords or keys that were typed into a command. Treat the logs as private.

CMD-spy uses this information only to show you what ran, explain it and warn you about suspicious activity.

## Where it is kept

- **Logs:** `%ProgramData%\CmdSpy\logs`. Other accounts on the same computer can usually read this folder.
- **Window settings:** `%LocalAppData%\CmdSpy\settings.json`.

The boot service, if you install it, writes to the same log folder. It records command windows from every account on the computer, including before anyone signs in.

**Investigate ▸ Turn on recommended Windows logging** changes Windows settings so that Windows itself also records command lines, scheduled tasks and PowerShell scripts in its own event logs. This happens only when you choose it.

## Sharing

CMD-spy does not send its logs anywhere. They leave your computer only if you copy, export or share them yourself. Check a report for private details before you share it.

## Keeping and deleting

Logs are kept until you delete them. To delete them, close CMD-spy, stop the boot service if it is installed, and delete the files in the log folder. Uninstalling CMD-spy or its boot service leaves the logs in place.

You can stop recording at any time with **Stop**, by closing CMD-spy from the tray, and by removing the boot service.

## Computers used by other people

CMD-spy records activity from everyone who uses the computer. If you run it on a shared or work computer, tell those people and follow the laws and rules that apply to you.

## Downloads

Downloading CMD-spy from GitHub or through a package manager is covered by that service's own privacy policy.

## Changes and questions

Changes to this policy are published on this page with a new date. For questions, open an issue at https://github.com/Eabusham2/CMD-spy/issues. Issues are public, so leave private logs out of them.
