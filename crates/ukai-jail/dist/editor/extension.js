// Deliberately avoid workspace settings, shell command strings and PATH lookup.
'use strict';
const vscode = require('vscode');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {promisify} = require('node:util');
const exec = promisify(require('node:child_process').execFile);
const commands = require('./package.json').contributes.commands;

async function execute(name) {
  if (!vscode.workspace.isTrusted || vscode.env.remoteName) throw Error('Open a trusted local project.');
  const folders = vscode.workspace.workspaceFolders ?? [];
  const folder = folders.length === 1 ? folders[0] : await vscode.window.showWorkspaceFolderPick();
  if (!folder || folder.uri.scheme !== 'file') return;
  const cwd = fs.realpathSync(folder.uri.fsPath);
  const local = path.join(os.homedir(), 'Library/Developer/Ukai/Ukai.app/Contents/MacOS/ukai');
  const configured = vscode.workspace.getConfiguration('ukai').inspect('executable')?.globalValue;
  const installed = path.join(os.homedir(), 'Applications/Ukai.app/Contents/MacOS/ukai');
  const binary = configured || (fs.existsSync(installed) ? installed : local);
  if (!path.isAbsolute(binary)) throw Error('Set ukai.executable to an absolute path in User Settings.');
  fs.accessSync(binary, fs.constants.X_OK);
  const args = [name];
  if (['review','diff','apply','discard','compare','stop','preview','replay'].includes(name)) {
    const {stdout} = await exec(binary, ['sessions', '--all', '--json'], {cwd, timeout: 10000, maxBuffer: 8*1024*1024});
    const live = ['stop','preview'].includes(name);
    const rows = JSON.parse(stdout).filter(r => r.workspace === cwd && r.active === live &&
      (name !== 'preview' || r.development?.listen) && /^att_[a-f0-9-]+$/.test(r.id));
    if (!rows.length) throw Error('No matching Ukai attempts for this workspace.');
    const pick = async (rows, title) => (await vscode.window.showQuickPick(rows.map(r => ({
      label: r.id, detail: [r.started, r.launch || r.profile, r.phase].join(' · '), row: r
    })), {title}))?.row;
    const first = await pick(rows, 'Ukai · ' + name);
    if (!first) return;
    if (name === 'preview') {
      const port = first.development.listen;
      if (Number.isInteger(port) && port > 0 && port <= 65535)
        await vscode.env.openExternal(vscode.Uri.parse('http://127.0.0.1:' + port + '/'));
      return;
    }
    if (name === 'replay') args.splice(0,1,'test','--from');
    args.push(first.id);
    if (name === 'apply') args.push('--interactive');
    if (name === 'compare') {
      const second = await pick(rows.filter(r => r !== first),'Ukai · Compare with');
      if (!second) return;
      args.push(second.id);
    }
    if (['discard','stop'].includes(name)) {
      const answer = await vscode.window.showWarningMessage(name + ' ' + first.id + '?', {modal:true}, 'Continue');
      if (!answer) return;
    }
  }
  const task = new vscode.Task({type:'ukai', action:name}, folder, name, 'Ukai',
    new vscode.ProcessExecution(binary, args, {cwd}), []);
  task.presentationOptions = {reveal:vscode.TaskRevealKind.Always, focus:true, panel:vscode.TaskPanelKind.New};
  await vscode.tasks.executeTask(task);
}
exports.activate = context => {
  for (const {command} of commands) context.subscriptions.push(
    vscode.commands.registerCommand(command, () => execute(command.slice(5)).catch(
      e => vscode.window.showErrorMessage('Ukai · ' + e.message))));
};
