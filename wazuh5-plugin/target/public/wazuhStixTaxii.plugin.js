/* Wazuh 5 STIX/TAXII settings UI bundle. */
(function () {
  'use strict';
  var APP_ID = 'stix-taxii-settings';
  var APP_TITLE = 'STIX/TAXII Settings';
  var CATEGORY = { id: 'wazuh-server-management', label: 'Server management', order: 800 };

  function WazuhStixTaxiiPlugin() {}
  WazuhStixTaxiiPlugin.prototype.setup = function (core) {
    core.application.register({
      id: APP_ID,
      title: APP_TITLE,
      order: 8001,
      category: CATEGORY,
      async mount(params) {
        params.element.innerHTML = '';
        var frame = document.createElement('iframe');
        frame.src = '/api/wazuh_stix_taxii/settings-app';
        frame.title = APP_TITLE;
        frame.style.cssText = 'border:0;width:100%;height:calc(100vh - 100px);min-height:720px;display:block;background:transparent';
        params.element.appendChild(frame);
        return function () { try { params.element.removeChild(frame); } catch (e) {} };
      },
    });
    return {};
  };
  WazuhStixTaxiiPlugin.prototype.start = function () { return {}; };
  WazuhStixTaxiiPlugin.prototype.stop = function () {};

  __osdBundles__.define('plugin/wazuhStixTaxii/public', function () {
    return { plugin: function () { return new WazuhStixTaxiiPlugin(); } };
  });
})();
