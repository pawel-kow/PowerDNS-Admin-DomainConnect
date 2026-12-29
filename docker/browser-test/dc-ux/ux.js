// Screenshots of the Domain Connect UX flows. Runs in the Playwright image on
// the compose network: BASE_URL is the app, /shots the output folder.
const { chromium } = require('playwright');
const BASE = process.env.BASE_URL || 'http://powerdns-admin';
const ZONE = 'ux-example.org';
const OUT = '/shots';

const TEMPLATE = {
  providerId: 'mailservice.example',
  providerName: 'Mail Service',
  serviceId: 'mail',
  serviceName: 'Hosted Mail',
  version: 1,
  description: "Routes the domain's mail to Mail Service",
  records: [
    { type: 'MX', host: '@', pointsTo: 'mx1.mailservice.example', priority: 10, ttl: 3600 },
    { type: 'SPFM', host: '@', spfRules: 'include:spf.mailservice.example' },
    { type: 'TXT', host: '@', data: 'mailservice-verification=%token%', ttl: 3600,
      txtConflictMatchingMode: 'Prefix', txtConflictMatchingPrefix: 'mailservice-verification=' },
  ],
};

async function shot(page, name) {
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true });
  console.log('screenshot', name);
}

// Hover an element and take the visible window with its tooltip
async function hoverShot(page, locator, name) {
  await locator.scrollIntoViewIfNeeded();
  await locator.hover();
  await page.locator('.tooltip.show').waitFor();
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${OUT}/${name}.png` });
  console.log('screenshot', name, '|', await page.locator('.tooltip.show').innerText());
  await page.mouse.move(0, 0);
  await page.locator('.tooltip.show').waitFor({ state: 'detached' });
}

async function setEditorText(page, text) {
  // Same effect as pasting the whole template into the editor
  await page.locator('#jsoneditor .cm-content').waitFor();
  await page.evaluate(t => window.editor.set({ text: t }), text);
}

async function apply(page, provider, service, query, prefix, expectChanged) {
  const url = `${BASE}/dc/sync/v2/domainTemplates/providers/${provider}/services/${service}/apply?domain=${ZONE}${query}`;
  await page.goto(url);
  if (expectChanged) {
    // textContent: the details may be collapsed
    const changed = await page.locator('#dc_changed_records').textContent();
    if (!changed.includes(expectChanged)) throw new Error(`no changed record ${expectChanged}`);
  }
  await shot(page, `${prefix}-1-preview`);
  // Everything expanded: record change details, current zone, zone after apply
  for (const [toggle, target] of [['#dc_toggle_details', '#dc_record_details'],
                                  ['#dc_toggle_current', '#dc_current_zone'],
                                  ['#dc_toggle_final', '#dc_final_zone']]) {
    if (!(await page.locator(target).evaluate(e => e.classList.contains('show')))) {
      await page.click(toggle);
      await page.locator(`${target}.show`).waitFor();
    }
  }
  await page.waitForTimeout(500);
  await shot(page, `${prefix}-1-preview-expanded`);
  // Hover texts: the ids of a template and of a record owner
  await hoverShot(page, page.locator('#dc_templates tbody td span[data-bs-toggle]').last(),
                  `${prefix}-1-hover-template`);
  const badge = page.locator('#tbl_dc_final_zone .dc-owner[data-bs-original-title*="/"], #tbl_dc_final_zone .dc-owner[title*="/"]').first();
  if (await badge.count()) await hoverShot(page, badge, `${prefix}-1-hover-owner`);
  const finalize = page.locator('a[href*="apply-finalize"]').first();
  await finalize.click();
  await page.waitForURL(/apply-finalize/);
  await shot(page, `${prefix}-2-applied`);
}

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  // generous: the app is slow on a busy host
  page.setDefaultTimeout(90000);
  page.setDefaultNavigationTimeout(90000);
  page.on('pageerror', e => console.log('pageerror', e.message));

  // --- Free online editor: edit, check and test a template ---
  await page.goto(`${BASE}/dc/free/templateedit`);
  await page.locator('#jsoneditor .cm-content').waitFor();
  await shot(page, 'editor-1-default');
  // the footer names the Domain Connect library and the editor release
  const versions = page.locator('#dc-versions');
  console.log('editor footer:', (await versions.innerText()).replace(/\s+/g, ' '));
  await page.locator('footer').screenshot({ path: `${OUT}/editor-0-footer.png` });

  await setEditorText(page, JSON.stringify(TEMPLATE, null, 2));
  await shot(page, 'editor-2-edited');

  await page.click('.button_reload_params');
  await page.waitForLoadState('load');
  await page.locator('#param_token').waitFor();
  await shot(page, 'editor-3-checked');

  await page.fill('#param_domain', ZONE);
  await page.fill('#param_host', '');
  await page.fill('#param_token', 'abc123');
  await page.click('.button_submit_params');
  await page.waitForLoadState('load');
  await page.locator('#tbl_records').waitFor();
  await shot(page, 'editor-4-tested');

  // A mistake: an invalid SPF term, then test again
  const broken = JSON.parse(JSON.stringify(TEMPLATE));
  broken.records[1].spfRules = 'inclde:spf.mailservice.example';
  await setEditorText(page, JSON.stringify(broken, null, 2));
  await page.click('.button_submit_params');
  await page.waitForLoadState('load');
  await shot(page, 'editor-5-error');

  // Fixed again; the values entered before the error are still there
  await setEditorText(page, JSON.stringify(TEMPLATE, null, 2));
  await page.click('.button_submit_params');
  await page.waitForLoadState('load');
  await page.locator('#tbl_records').waitFor();
  await shot(page, 'editor-6-fixed');

  // --- Sync apply flow ---
  await page.goto(`${BASE}/login`);
  await page.fill('#username', process.env.BROWSER_TEST_USERNAME || 'browser-admin');
  await page.fill('#password', process.env.BROWSER_TEST_PASSWORD || 'BrowserTest123!');
  await page.click('button[type=submit]:has-text("Sign In")');
  await page.waitForURL(u => !u.pathname.startsWith('/login'));

  await page.goto(`${BASE}/domain/${ZONE}`);
  await shot(page, 'zone-0-before');
  console.log('app footer:', (await page.locator('footer.app-footer').innerText()).replace(/\s+/g, ' '));
  await page.locator('footer.app-footer').screenshot({ path: `${OUT}/zone-0-footer.png` });
  // The zone's MX is replaced by the template's: shown as a changed record
  await apply(page, 'mailservice.example', 'mail', '&token=abc123', 'apply1', 'mx1.mailservice.example');
  await page.goto(`${BASE}/domain/${ZONE}`);
  await shot(page, 'zone-1-after-first');
  await apply(page, 'newsletter.example', 'campaigns', '', 'apply2');
  await page.goto(`${BASE}/domain/${ZONE}`);
  await shot(page, 'zone-2-after-second');
  await hoverShot(page, page.locator('#tbl_dc_zone_templates tbody td span[data-bs-toggle]').first(),
                  'zone-2-hover-template');
  // The shared SPF record: owned by several templates
  const spf = page.locator('#tbl_records tr', { hasText: 'v=spf1' }).locator('.dc-owner').last();
  // the owner badges are shown in the Comment cell
  const cellIndex = await spf.evaluate(e => e.closest('td').cellIndex);
  if (cellIndex !== 5) throw new Error(`owner badge in cell ${cellIndex}, not in Comment`);
  // editing the record shows its comment only, not the badges; Save and
  // Cancel are both shown, Cancel restores the row
  const spfRow = page.locator('#tbl_records tr', { hasText: 'v=spf1' });
  await spfRow.locator('.button_edit').click();
  const comment = await page.locator('#record_comment').inputValue();
  if (comment !== '') throw new Error(`comment field holds "${comment}"`);
  await page.locator('#tbl_records .button_cancel').waitFor({ state: 'visible' });
  await shot(page, 'zone-2-editing-owned-record');
  console.log('edit check: comment field empty, Cancel shown');
  await page.click('#tbl_records .button_cancel');
  await page.locator('#record_comment').waitFor({ state: 'detached' });
  await hoverShot(page, spf, 'zone-2-hover-owner');

  // --- Remove a template from the zone page ---
  await page.locator('#tbl_dc_zone_templates tr', { hasText: 'campaigns' })
    .locator('.dc-template-remove').click();
  await page.locator('#dc_remove').waitFor();
  await shot(page, 'remove-1-confirm');
  await page.click('#dc_remove');
  await page.locator('#dc_back_to_zone').waitFor();
  await shot(page, 'remove-2-removed');
  await page.click('#dc_back_to_zone');
  await page.locator('#tbl_records').waitFor();
  await page.waitForLoadState('networkidle');
  await shot(page, 'zone-3-after-remove');

  // --- Delete a template's record by hand: asked what to do with the template ---
  const mxRow = page.locator('#tbl_records tr', { hasText: 'mx1.mailservice.example' });
  await mxRow.locator('.button_delete').click();
  await page.click('#button_delete_confirm');
  await page.click('.button_apply_changes');
  await page.click('#button_apply_confirm');
  await page.locator('#dc_modal_edit_check.show').waitFor();
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${OUT}/edit-1-confirm-template-removal.png` });
  await page.click('#dc_edit_cascade');
  await page.waitForURL(u => true);
  await page.waitForTimeout(3000);
  await page.waitForLoadState('networkidle');
  await shot(page, 'edit-2-after-cascade');
  const left = await page.locator('#tbl_dc_zone_templates').count();
  if (left !== 0) throw new Error('templates card still shown after the cascade');
  console.log('edit check: templates removed with the record');

  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
