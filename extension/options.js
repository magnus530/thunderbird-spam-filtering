const fields = ['apiUrl', 'token'];

messenger.storage.local.get(fields).then(saved => {
  for (const field of fields) document.getElementById(field).value = saved[field] ?? '';
});

document.getElementById('save').addEventListener('click', async () => {
  await messenger.storage.local.set(Object.fromEntries(fields.map(f => [f, document.getElementById(f).value.trim()])));
  document.getElementById('status').textContent = 'Saved';
});
