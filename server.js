
app.post('/api/license/activate', actLimit, needUser, async (req, res) => {
  try {
    const k = str(req.body.key).trim().toUpperCase();

    if (!KEYRE.test(k)) {
      return res.status(400).json({
        error: 'Klucz ma format CRACKGG-XXXX-XXXX-XXXX-XXXX.'
      });
    }

    const l = await db.prepare(
      'SELECT * FROM licenses WHERE key=?'
    ).get(k);

    if (!l || l.status !== 'unused' || l.user_id) {
      await audit(req.uid, 'license_activate_fail', req.ip);

      return res.status(400).json({
        error: 'Klucz jest nieprawidłowy, zablokowany lub został już użyty.'
      });
    }

    const u = await db.prepare(
      'SELECT email FROM users WHERE id=?'
    ).get(req.uid);

    if (!u) {
      return res.status(401).json({
        error: 'Nie znaleziono konta użytkownika.'
      });
    }

    if (
      l.assigned_email &&
      l.assigned_email.toLowerCase() !== u.email.toLowerCase()
    ) {
      return res.status(403).json({
        error: 'Ten klucz jest przypisany do innego konta.'
      });
    }

    const r = await db.prepare(`
      UPDATE licenses
      SET
        status = 'active',
        user_id = ?,
        activated_at = CURRENT_TIMESTAMP,
        expires_at = CASE
          WHEN duration_days IS NULL THEN NULL
          ELSE CURRENT_TIMESTAMP + (
            duration_days * INTERVAL '1 day'
          )
        END
      WHERE id = ?
        AND status = 'unused'
        AND user_id IS NULL
    `).run(req.uid, l.id);

    if (r.changes !== 1) {
      return res.status(409).json({
        error: 'Klucz został właśnie użyty.'
      });
    }

    await lev(l.id, 'activated', 'Konto: ' + req.uid);
    await audit(req.uid, 'license_activate', req.ip);

    const activatedLicense = await currentLicense(req.uid);

    return res.json({
      ok: true,
      message: 'Licencja została aktywowana.',
      current: pub(activatedLicense)
    });

  } catch (error) {
    console.error('[CrackGG] License activation error:', error);

    return res.status(500).json({
      error: 'Błąd podczas aktywacji licencji. Sprawdź logi serwera.'
    });
  }
});
