/**
 * Katha Review -> Google Sheet sync.
 *
 * Setup:
 *  1. Open your Google Sheet -> Extensions -> Apps Script, paste this file.
 *  2. Project Settings (gear) -> Script properties -> add  SECRET = <any long random text>
 *  3. Deploy -> New deployment -> type "Web app"
 *       Execute as: Me      Who has access: Anyone
 *     Copy the Web app URL.
 *  4. Put the URL in SHEET_WEBHOOK_URL and the same secret in SHEET_SECRET
 *     (env vars of the app / Vercel).
 *  After changing this code: Deploy -> Manage deployments -> edit -> New version.
 *
 * One tab per person. Columns: Day | Name | Review. The tab is rewritten with the
 * person's current reviews whenever they add, edit or delete one.
 */
function doPost(e) {
  var lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    var data = JSON.parse(e.postData.contents);
    var secret = PropertiesService.getScriptProperties().getProperty('SECRET');
    if (!secret || data.secret !== secret) return out_({ok: false, error: 'unauthorized'});

    var ss = SpreadsheetApp.getActiveSpreadsheet();
    var title = String(data.sheet || 'User').replace(/[\[\]:*?\/\\]/g, '_').substring(0, 31) || 'User';
    var sh = ss.getSheetByName(title) || ss.insertSheet(title);

    sh.clear();
    sh.getRange(1, 1, 1, 3).setValues([['Day', 'Name', 'Review']]).setFontWeight('bold');
    sh.setFrozenRows(1);

    var rows = (data.rows || []).map(function (r) {
      return [safe_(r.day), safe_(r.name), safe_(r.review)];
    });
    if (rows.length) {
      sh.getRange(2, 1, rows.length, 3).setValues(rows)
        .setVerticalAlignment('top');
      sh.getRange(2, 3, rows.length, 1).setWrap(true);
    }
    sh.setColumnWidth(1, 70);
    sh.setColumnWidth(2, 160);
    sh.setColumnWidth(3, 600);

    // Remove the default empty "Sheet1" once real tabs exist.
    var blank = ss.getSheetByName('Sheet1');
    if (blank && ss.getSheets().length > 1 && blank.getLastRow() === 0) ss.deleteSheet(blank);

    return out_({ok: true, rows: rows.length});
  } catch (err) {
    return out_({ok: false, error: String(err)});
  } finally {
    lock.releaseLock();
  }
}

// Stop text like "=1+1" from being run as a formula.
function safe_(v) {
  v = String(v == null ? '' : v);
  return /^[=+\-@]/.test(v) ? "'" + v : v;
}

function out_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
