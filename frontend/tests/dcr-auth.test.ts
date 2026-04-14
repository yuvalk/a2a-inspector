/**
 * Tests for DCR (Dynamic Client Registration) authentication UI
 */

import {describe, it, expect, beforeEach} from 'vitest';

describe('DCR Authentication UI', () => {
  let authTypeSelect: HTMLSelectElement;
  let authInputsContainer: HTMLElement;

  beforeEach(() => {
    document.body.innerHTML = `
      <div id="app">
        <select id="auth-type" class="auth-type-select">
          <option value="none">No Auth</option>
          <option value="basic">Basic Auth</option>
          <option value="bearer">Bearer Token</option>
          <option value="api-key">API Key</option>
          <option value="oauth2-dcr">OAuth2 (DCR)</option>
        </select>
        <div id="auth-inputs" class="auth-inputs"></div>
        <div id="headers-list"></div>
      </div>
    `;

    authTypeSelect = document.getElementById('auth-type') as HTMLSelectElement;
    authInputsContainer = document.getElementById('auth-inputs') as HTMLElement;
  });

  describe('Auth Type Selection', () => {
    it('should include oauth2-dcr option', () => {
      const options = Array.from(authTypeSelect.options).map(opt => opt.value);
      expect(options).toContain('oauth2-dcr');
    });

    it('should have five auth type options', () => {
      const options = Array.from(authTypeSelect.options).map(opt => opt.value);
      expect(options).toEqual([
        'none',
        'basic',
        'bearer',
        'api-key',
        'oauth2-dcr',
      ]);
    });
  });

  describe('DCR Auth Input Rendering', () => {
    beforeEach(() => {
      authTypeSelect.value = 'oauth2-dcr';
      renderAuthInputs(authTypeSelect.value);
    });

    it('should render mode tabs', () => {
      const tabs = authInputsContainer.querySelectorAll('.dcr-mode-tab');
      expect(tabs.length).toBe(3);
      expect(tabs[0].textContent).toBe('Service Account Key');
      expect(tabs[1].textContent).toBe('Pre-signed JWT');
      expect(tabs[2].textContent).toBe('Manual Credentials');
    });

    it('should have first tab active by default', () => {
      const activeTab = authInputsContainer.querySelector(
        '.dcr-mode-tab.active',
      );
      expect(activeTab).toBeTruthy();
      expect(activeTab?.textContent).toBe('Service Account Key');
    });

    it('should render SA key textarea for default mode', () => {
      const textarea = document.getElementById(
        'dcr-sa-key',
      ) as HTMLTextAreaElement;
      expect(textarea).toBeTruthy();
      expect(textarea.tagName).toBe('TEXTAREA');
    });

    it('should render audience, subject, and order ID inputs for SA key mode', () => {
      expect(document.getElementById('dcr-audience')).toBeTruthy();
      expect(document.getElementById('dcr-subject')).toBeTruthy();
      expect(document.getElementById('dcr-order-id')).toBeTruthy();
    });

    it('should render DCR target URL input', () => {
      const targetUrl = document.getElementById(
        'dcr-target-url',
      ) as HTMLInputElement;
      expect(targetUrl).toBeTruthy();
    });

    it('should render redirect URI with default value', () => {
      const redirectUri = document.getElementById(
        'dcr-redirect-uri',
      ) as HTMLInputElement;
      expect(redirectUri).toBeTruthy();
      expect(redirectUri.value).toContain('/oauth2/callback');
    });

    it('should render register button', () => {
      const registerBtn = document.getElementById('dcr-register-btn');
      expect(registerBtn).toBeTruthy();
      expect(registerBtn?.textContent).toBe('Register Client');
    });

    it('should render step indicator', () => {
      const indicator = document.getElementById('dcr-step-indicator');
      expect(indicator).toBeTruthy();
      expect(indicator?.innerHTML).toContain('1. Register');
      expect(indicator?.innerHTML).toContain('2. Authorize');
      expect(indicator?.innerHTML).toContain('3. Connect');
    });

    it('should have OAuth2 section hidden initially', () => {
      const oauth2Section = document.getElementById('dcr-oauth2-section');
      expect(oauth2Section).toBeTruthy();
      expect(oauth2Section?.style.display).toBe('none');
    });
  });

  describe('Mode Switching', () => {
    beforeEach(() => {
      authTypeSelect.value = 'oauth2-dcr';
      renderAuthInputs(authTypeSelect.value);
    });

    it('should switch to pre-signed JWT mode', () => {
      const modeContent = document.getElementById(
        'dcr-mode-content',
      ) as HTMLElement;
      renderDcrModeContent('presigned-jwt', modeContent);

      const jwtTextarea = document.getElementById(
        'dcr-presigned-jwt',
      ) as HTMLTextAreaElement;
      expect(jwtTextarea).toBeTruthy();
      expect(jwtTextarea.tagName).toBe('TEXTAREA');

      // SA key fields should not exist
      expect(document.getElementById('dcr-sa-key')).toBeNull();
      expect(document.getElementById('dcr-audience')).toBeNull();
    });

    it('should switch to manual credentials mode', () => {
      const modeContent = document.getElementById(
        'dcr-mode-content',
      ) as HTMLElement;
      renderDcrModeContent('manual-creds', modeContent);

      expect(document.getElementById('dcr-client-id')).toBeTruthy();
      expect(document.getElementById('dcr-client-secret')).toBeTruthy();

      // SA key fields should not exist
      expect(document.getElementById('dcr-sa-key')).toBeNull();

      // Common fields hidden in manual mode
      const commonFields = document.getElementById('dcr-common-fields');
      expect(commonFields?.style.display).toBe('none');
    });

    it('should switch back to SA key mode', () => {
      const modeContent = document.getElementById(
        'dcr-mode-content',
      ) as HTMLElement;

      // Switch to manual, then back to SA key
      renderDcrModeContent('manual-creds', modeContent);
      renderDcrModeContent('sa-key', modeContent);

      expect(document.getElementById('dcr-sa-key')).toBeTruthy();
      expect(document.getElementById('dcr-audience')).toBeTruthy();

      // Common fields visible again
      const commonFields = document.getElementById('dcr-common-fields');
      expect(commonFields?.style.display).toBe('');
    });
  });

  describe('Custom Header Generation - OAuth2 DCR', () => {
    beforeEach(() => {
      authTypeSelect.value = 'oauth2-dcr';
      renderAuthInputs(authTypeSelect.value);
    });

    it('should return empty headers for oauth2-dcr (token managed server-side)', () => {
      const headers = getCustomHeaders();
      // No Authorization header should be set - token is managed server-side
      expect(headers['Authorization']).toBeUndefined();
    });

    it('should still include custom headers from header list', () => {
      const headersList = document.getElementById('headers-list')!;
      headersList.innerHTML = `
        <div class="header-item">
          <input class="header-name" value="X-Custom" />
          <input class="header-value" value="custom-value" />
        </div>
      `;

      const headers = getCustomHeaders();
      expect(headers['Authorization']).toBeUndefined();
      expect(headers['X-Custom']).toBe('custom-value');
    });
  });

  describe('Switching Between Auth Types', () => {
    it('should clear DCR inputs when switching to bearer', () => {
      authTypeSelect.value = 'oauth2-dcr';
      renderAuthInputs(authTypeSelect.value);
      expect(document.getElementById('dcr-sa-key')).toBeTruthy();

      authTypeSelect.value = 'bearer';
      renderAuthInputs(authTypeSelect.value);
      expect(document.getElementById('dcr-sa-key')).toBeNull();
      expect(document.getElementById('bearer-token')).toBeTruthy();
    });

    it('should clear bearer inputs when switching to DCR', () => {
      authTypeSelect.value = 'bearer';
      renderAuthInputs(authTypeSelect.value);
      expect(document.getElementById('bearer-token')).toBeTruthy();

      authTypeSelect.value = 'oauth2-dcr';
      renderAuthInputs(authTypeSelect.value);
      expect(document.getElementById('bearer-token')).toBeNull();
      expect(document.getElementById('dcr-sa-key')).toBeTruthy();
    });
  });
});

// Helper functions that mirror the actual implementation

function createAuthInput(
  id: string,
  label: string,
  type: string,
  placeholder: string,
  defaultValue = '',
): HTMLElement {
  const group = document.createElement('div');
  group.className = 'auth-input-group';

  const labelEl = document.createElement('label');
  labelEl.htmlFor = id;
  labelEl.textContent = label;

  const inputEl = document.createElement('input');
  inputEl.type = type;
  inputEl.id = id;
  inputEl.placeholder = placeholder;
  inputEl.value = defaultValue;

  group.appendChild(labelEl);
  group.appendChild(inputEl);
  return group;
}

function renderDcrModeContent(mode: string, container: HTMLElement) {
  container.replaceChildren();

  switch (mode) {
    case 'sa-key': {
      const saKeyGroup = document.createElement('div');
      saKeyGroup.className = 'auth-input-group';
      const saKeyLabel = document.createElement('label');
      saKeyLabel.htmlFor = 'dcr-sa-key';
      saKeyLabel.textContent = 'Service Account Key (JSON)';
      const saKeyTextarea = document.createElement('textarea');
      saKeyTextarea.id = 'dcr-sa-key';
      saKeyTextarea.className = 'sa-key-textarea';
      saKeyTextarea.placeholder = 'Paste service account key JSON here...';
      saKeyGroup.appendChild(saKeyLabel);
      saKeyGroup.appendChild(saKeyTextarea);
      container.appendChild(saKeyGroup);

      container.appendChild(
        createAuthInput(
          'dcr-audience',
          'Audience',
          'text',
          'e.g., https://mycompany.com',
        ),
      );
      container.appendChild(
        createAuthInput(
          'dcr-subject',
          'Subject (Procurement Account ID)',
          'text',
          'Procurement account ID',
        ),
      );
      container.appendChild(
        createAuthInput(
          'dcr-order-id',
          'Order ID',
          'text',
          'Marketplace order ID',
        ),
      );

      const commonFields = document.getElementById('dcr-common-fields');
      if (commonFields) commonFields.style.display = '';
      break;
    }

    case 'presigned-jwt': {
      const jwtGroup = document.createElement('div');
      jwtGroup.className = 'auth-input-group';
      const jwtLabel = document.createElement('label');
      jwtLabel.htmlFor = 'dcr-presigned-jwt';
      jwtLabel.textContent = 'Software Statement JWT';
      const jwtTextarea = document.createElement('textarea');
      jwtTextarea.id = 'dcr-presigned-jwt';
      jwtTextarea.className = 'sa-key-textarea';
      jwtTextarea.placeholder =
        'Paste pre-signed software statement JWT here...';
      jwtGroup.appendChild(jwtLabel);
      jwtGroup.appendChild(jwtTextarea);
      container.appendChild(jwtGroup);

      const commonFields = document.getElementById('dcr-common-fields');
      if (commonFields) commonFields.style.display = '';
      break;
    }

    case 'manual-creds': {
      container.appendChild(
        createAuthInput('dcr-client-id', 'Client ID', 'text', 'Enter client ID'),
      );
      container.appendChild(
        createAuthInput(
          'dcr-client-secret',
          'Client Secret',
          'password',
          'Enter client secret',
        ),
      );

      const commonFields = document.getElementById('dcr-common-fields');
      if (commonFields) commonFields.style.display = 'none';
      break;
    }
  }
}

function renderAuthInputs(authType: string) {
  const authInputsContainer = document.getElementById('auth-inputs')!;
  authInputsContainer.replaceChildren();

  switch (authType) {
    case 'bearer':
      authInputsContainer.appendChild(
        createAuthInput(
          'bearer-token',
          'Token',
          'password',
          'Enter your bearer token',
        ),
      );
      break;

    case 'api-key': {
      const grid = document.createElement('div');
      grid.className = 'auth-input-grid';
      grid.appendChild(
        createAuthInput(
          'api-key-header',
          'Header Name',
          'text',
          'e.g., X-API-Key',
          'X-API-Key',
        ),
      );
      grid.appendChild(
        createAuthInput(
          'api-key-value',
          'API Key',
          'password',
          'Enter your API key',
        ),
      );
      authInputsContainer.appendChild(grid);
      break;
    }

    case 'basic':
      authInputsContainer.appendChild(
        createAuthInput('basic-username', 'Username', 'text', 'Enter username'),
      );
      authInputsContainer.appendChild(
        createAuthInput(
          'basic-password',
          'Password',
          'password',
          'Enter password',
        ),
      );
      break;

    case 'oauth2-dcr': {
      const tabContainer = document.createElement('div');
      tabContainer.className = 'dcr-mode-tabs';

      const modes = [
        {id: 'sa-key', label: 'Service Account Key'},
        {id: 'presigned-jwt', label: 'Pre-signed JWT'},
        {id: 'manual-creds', label: 'Manual Credentials'},
      ];

      const modeContent = document.createElement('div');
      modeContent.id = 'dcr-mode-content';

      modes.forEach((mode, index) => {
        const tab = document.createElement('button');
        tab.type = 'button';
        tab.className = `dcr-mode-tab${index === 0 ? ' active' : ''}`;
        tab.textContent = mode.label;
        tab.dataset.mode = mode.id;
        tab.addEventListener('click', () => {
          tabContainer
            .querySelectorAll('.dcr-mode-tab')
            .forEach(t => t.classList.remove('active'));
          tab.classList.add('active');
          renderDcrModeContent(mode.id, modeContent);
        });
        tabContainer.appendChild(tab);
      });

      authInputsContainer.appendChild(tabContainer);
      authInputsContainer.appendChild(modeContent);
      renderDcrModeContent('sa-key', modeContent);

      const commonSection = document.createElement('div');
      commonSection.id = 'dcr-common-fields';
      commonSection.appendChild(
        createAuthInput(
          'dcr-target-url',
          'DCR Target URL',
          'text',
          'Auto-detected from agent card',
        ),
      );
      commonSection.appendChild(
        createAuthInput(
          'dcr-redirect-uri',
          'Redirect URI',
          'text',
          'http://localhost/oauth2/callback',
          'http://localhost/oauth2/callback',
        ),
      );
      authInputsContainer.appendChild(commonSection);

      const registerBtn = document.createElement('button');
      registerBtn.type = 'button';
      registerBtn.id = 'dcr-register-btn';
      registerBtn.textContent = 'Register Client';
      registerBtn.className = 'dcr-action-btn';
      authInputsContainer.appendChild(registerBtn);

      const stepIndicator = document.createElement('div');
      stepIndicator.id = 'dcr-step-indicator';
      stepIndicator.className = 'dcr-step-indicator';
      stepIndicator.innerHTML = [
        '<span class="dcr-step active">1. Register</span>',
        '<span class="dcr-step-arrow">\u2192</span>',
        '<span class="dcr-step pending">2. Authorize</span>',
        '<span class="dcr-step-arrow">\u2192</span>',
        '<span class="dcr-step pending">3. Connect</span>',
      ].join('');
      authInputsContainer.appendChild(stepIndicator);

      const oauth2Section = document.createElement('div');
      oauth2Section.id = 'dcr-oauth2-section';
      oauth2Section.style.display = 'none';
      authInputsContainer.appendChild(oauth2Section);

      break;
    }

    case 'none':
    default:
      break;
  }
}

function getInputValue(id: string): string {
  const input = document.getElementById(id) as HTMLInputElement;
  return input?.value.trim() || '';
}

function getCustomHeaders(): Record<string, string> {
  const headers: Record<string, string> = {};
  const authTypeSelect = document.getElementById(
    'auth-type',
  ) as HTMLSelectElement;
  const authType = authTypeSelect.value;

  switch (authType) {
    case 'bearer': {
      const token = getInputValue('bearer-token');
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
      break;
    }

    case 'api-key': {
      const headerName = getInputValue('api-key-header');
      const value = getInputValue('api-key-value');
      if (headerName && value) {
        headers[headerName] = value;
      }
      break;
    }

    case 'basic': {
      const username = getInputValue('basic-username');
      const password = getInputValue('basic-password');
      if (username && password) {
        const credentials = btoa(`${username}:${password}`);
        headers['Authorization'] = `Basic ${credentials}`;
      }
      break;
    }

    case 'oauth2-dcr':
      // Token is managed server-side via dcr_sessions
      break;

    case 'none':
    default:
      break;
  }

  const headersList = document.getElementById('headers-list')!;
  const headerItems = headersList.querySelectorAll('.header-item');

  headerItems.forEach(item => {
    const nameInput = item.querySelector('.header-name') as HTMLInputElement;
    const valueInput = item.querySelector('.header-value') as HTMLInputElement;

    const name = nameInput?.value.trim();
    const value = valueInput?.value.trim();

    if (name && value) {
      headers[name] = value;
    }
  });

  return headers;
}
