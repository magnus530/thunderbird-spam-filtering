// For every new email: ask the API if it's phishing. If yes, mark it as Junk and move it to the Junk folder.

messenger.messages.onNewMailReceived.addListener(async (folder, messageList) => {
  for (const message of messageList.messages) {
    await checkMessage(message);
  }
});

async function checkMessage(message) {
  // Thunderbird's own junk filter already caught it: leave it alone
  if (message.junk) return;

  try {
    const settings = await messenger.storage.local.get(['apiUrl', 'token']);
    const rawEmail = await messenger.messages.getRaw(message.id, { data_format: 'File' });

    const res = await fetch(settings.apiUrl + '/classify', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + settings.token },
      body: rawEmail,
    });
    const result = await res.json();
    if (result.label !== 'phishing') return;

    await messenger.messages.update(message.id, { junk: true });
    const junkFolders = await messenger.folders.query({ accountId: message.folder.accountId, specialUse: ['junk'] });
    if (junkFolders.length > 0) {
      await messenger.messages.move([message.id], junkFolders[0].id);
    }
  } catch (err) {
    console.error('Phishing check failed:', err);
  }
}
