(function () {
  'use strict';

  var compat =
    typeof flarum !== 'undefined' &&
    flarum &&
    flarum.core &&
    flarum.core.compat
      ? flarum.core.compat['admin/app']
      : null;

  var app = compat && compat.default ? compat.default : compat;

  if (app && app.initializers && typeof app.initializers.add === 'function') {
    app.initializers.add('paymos-paymos', function () {
      app.extensionData
        .for('paymos-paymos')
        .registerSetting({
          setting: 'paymos.enabled',
          type: 'boolean',
          label: app.translator.trans('paymos-paymos.admin.settings.enabled_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.enabled_help'),
        })
        .registerSetting({
          setting: 'paymos.api_key',
          type: 'text',
          label: app.translator.trans('paymos-paymos.admin.settings.api_key_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.api_key_help'),
        })
        .registerSetting({
          setting: 'paymos.api_secret',
          type: 'password',
          label: app.translator.trans('paymos-paymos.admin.settings.api_secret_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.api_secret_help'),
        })
        .registerSetting({
          setting: 'paymos.project_id',
          type: 'text',
          label: app.translator.trans('paymos-paymos.admin.settings.project_id_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.project_id_help'),
        })
        .registerSetting({
          setting: 'paymos.webhook_secret',
          type: 'password',
          label: app.translator.trans('paymos-paymos.admin.settings.webhook_secret_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.webhook_secret_help'),
        })
        .registerSetting({
          setting: 'paymos.secondary_webhook_secret',
          type: 'password',
          label: app.translator.trans('paymos-paymos.admin.settings.secondary_webhook_secret_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.secondary_webhook_secret_help'),
        })
        .registerSetting({
          setting: 'paymos.webhook_tolerance',
          type: 'number',
          min: 1,
          max: 3600,
          label: app.translator.trans('paymos-paymos.admin.settings.webhook_tolerance_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.webhook_tolerance_help'),
        })
        .registerSetting({
          setting: 'paymos.http_timeout',
          type: 'number',
          min: 5,
          max: 60,
          label: app.translator.trans('paymos-paymos.admin.settings.http_timeout_label'),
          help: app.translator.trans('paymos-paymos.admin.settings.http_timeout_help'),
        })
        .registerPermission(
          {
            icon: 'fas fa-coins',
            label: app.translator.trans('paymos-paymos.admin.permissions.create_invoices_label'),
            permission: 'paymos.createInvoices',
          },
          'moderate'
        );
    });
  }

  if (typeof module !== 'undefined' && module) {
    module.exports = {};
  }
})();
