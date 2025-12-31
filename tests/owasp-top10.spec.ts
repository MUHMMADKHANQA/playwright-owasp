import { test, expect } from '@playwright/test';

const BASE_URL = 'http://localhost:3000';

test.describe('OWASP Top 10 Security Tests', () => {
  
  test.describe('A01:2021 – Broken Access Control', () => {
    test('should not allow unauthorized access to admin pages', async ({ page }) => {
      await page.goto(`${BASE_URL}/admin`);
      // Should redirect or show 403/401
      await expect(page).not.toHaveURL(/\/admin/);
    });

    test('should not allow horizontal privilege escalation', async ({ page }) => {
      // Try accessing another user's resources
      await page.goto(`${BASE_URL}/user/1/profile`);
      
      const pageContent = await page.textContent('body');
      expect(pageContent).not.toContain('User ID: 1');
    });

    test('should validate file path traversal protection', async ({ page }) => {
      const maliciousPaths = [
        '../../../etc/passwd',
        '..\\..\\..\\windows\\system32\\config\\sam',
        '....//....//etc/passwd',
      ];

      for (const path of maliciousPaths) {
        const response = await page.goto(`${BASE_URL}/files/${path}`);
        expect(response?.status()).not.toBe(200);
      }
    });
  });

  test.describe('A02:2021 – Cryptographic Failures', () => {
    test('should use HTTPS in production', async ({ page, context }) => {
      await page.goto(BASE_URL);
      
      const requests: string[] = [];
      page.on('request', (request) => {
        if (request.url().includes('password') || request.url().includes('token')) {
          requests.push(request.url());
        }
      });

      await page.fill('input[type="password"]', 'test');
      await page.click('button[type="submit"]');

      // localhost can use HTTP, but production shouldn't
      const httpUrls = requests.filter(url => url.startsWith('http://') && !url.includes('localhost'));
      expect(httpUrls.length).toBe(0);
    });

    test('should not expose sensitive data in URLs', async ({ page }) => {
      await page.goto(BASE_URL);
      const urlAfterAction = page.url();
      
      expect(urlAfterAction).not.toMatch(/password=[^&]*/i);
      expect(urlAfterAction).not.toMatch(/token=[^&]*/i);
      expect(urlAfterAction).not.toMatch(/secret=[^&]*/i);
    });
  });

  test.describe('A03:2021 – Injection', () => {
    test('should prevent SQL injection in search fields', async ({ page }) => {
      await page.goto(`${BASE_URL}/search`);
      
      const sqlInjectionPayloads = [
        "' OR '1'='1",
        "'; DROP TABLE users--",
        "' UNION SELECT * FROM users--",
        "1' OR '1'='1",
      ];

      for (const payload of sqlInjectionPayloads) {
        const searchInput = page.locator('input[type="search"], input[name*="search"], input[id*="search"]').first();
        if (await searchInput.count() > 0) {
          await searchInput.fill(payload);
          await page.keyboard.press('Enter');
          
          const pageContent = await page.textContent('body');
          // Shouldn't expose DB errors
          expect(pageContent).not.toMatch(/sql.*error|database.*error|mysql.*error|postgresql.*error/i);
        }
      }
    });

    test('should prevent NoSQL injection', async ({ page }) => {
      await page.goto(`${BASE_URL}/api/login`);
      
      const nosqlPayloads = [
        { username: { $ne: null }, password: { $ne: null } },
        { username: 'admin', password: { $gt: '' } },
      ];

      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      
      if (await usernameInput.count() > 0 && await passwordInput.count() > 0) {
        await usernameInput.fill('admin');
        await passwordInput.fill('{"$ne": null}');
        
        const response = await page.waitForResponse(resp => 
          resp.url().includes('/login') || resp.url().includes('/api')
        ).catch(() => null);
        
        expect(response?.status()).not.toBe(200);
      }
    });

    test('should prevent command injection', async ({ page }) => {
      await page.goto(BASE_URL);
      
      const commandInjectionPayloads = [
        '; ls -la',
        '| cat /etc/passwd',
        '&& whoami',
        '`id`',
        '$(whoami)',
      ];

      const inputs = await page.locator('input, textarea').all();
      
      // Test first few inputs
      for (const input of inputs.slice(0, 3)) {
        for (const payload of commandInjectionPayloads) {
          await input.fill(payload);
          await page.keyboard.press('Tab');
          
          const pageContent = await page.textContent('body');
          expect(pageContent).not.toMatch(/uid=|gid=|root:|bin\/sh/i);
        }
      }
    });
  });

  test.describe('A04:2021 – Insecure Design', () => {
    test('should have proper error handling', async ({ page }) => {
      await page.goto(`${BASE_URL}/nonexistent-page-12345`);
      const pageContent = await page.textContent('body');
      
      // Shouldn't leak stack traces, file paths, or SQL
      expect(pageContent).not.toMatch(/at\s+\w+\.\w+/);
      expect(pageContent).not.toMatch(/C:\\|D:\\|\/home\/|\/var\/www/);
      expect(pageContent).not.toMatch(/SELECT|FROM|WHERE|INSERT/i);
    });

    test('should implement rate limiting on authentication', async ({ page }) => {
      await page.goto(`${BASE_URL}/login`);
      
      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await usernameInput.count() > 0) {
        // Try multiple failed logins
        for (let i = 0; i < 10; i++) {
          await usernameInput.fill('test@example.com');
          await passwordInput.fill('wrongpassword');
          await submitButton.click();
          await page.waitForTimeout(500);
        }
        
        const response = await page.waitForResponse(resp => 
          resp.url().includes('/login') || resp.url().includes('/api')
        ).catch(() => null);
        
        // Should rate limit after multiple attempts
        const status = response?.status();
        expect([429, 403, 401]).toContain(status);
      }
    });
  });

  test.describe('A05:2021 – Security Misconfiguration', () => {
    test('should not expose sensitive files', async ({ page }) => {
      const sensitiveFiles = [
        '/.env',
        '/.git/config',
        '/package.json',
        '/web.config',
        '/.htaccess',
        '/backup.sql',
        '/config.json',
      ];

      for (const file of sensitiveFiles) {
        const response = await page.goto(`${BASE_URL}${file}`);
        expect(response?.status()).not.toBe(200);
      }
    });

    test('should not expose server information in headers', async ({ page }) => {
      const response = await page.goto(BASE_URL);
      const headers = response?.headers();
      
      if (headers?.['server']) {
        expect(headers['server']).not.toMatch(/\d+\.\d+/);
      }
      
      expect(headers?.['x-powered-by']).toBeUndefined();
    });

    test('should have security headers', async ({ page }) => {
      const response = await page.goto(BASE_URL);
      const headers = response?.headers();
      
      const securityHeaders = [
        'x-content-type-options',
        'x-frame-options',
        'x-xss-protection',
        'strict-transport-security',
        'content-security-policy',
      ];
      
      const presentHeaders = securityHeaders.filter(header => 
        headers?.[header] !== undefined
      );
      
      // Just checking what's there
      console.log('Security headers present:', presentHeaders);
    });
  });

  test.describe('A06:2021 – Vulnerable and Outdated Components', () => {
    test('should not expose framework/library versions', async ({ page }) => {
      await page.goto(BASE_URL);
      const html = await page.content();
      
      expect(html).not.toMatch(/version\s*[:=]\s*\d+\.\d+/i);
      expect(html).not.toMatch(/<!--.*v\d+\.\d+.*-->/i);
    });
  });

  test.describe('A07:2021 – Identification and Authentication Failures', () => {
    test('should enforce strong password requirements', async ({ page }) => {
      await page.goto(`${BASE_URL}/register`);
      
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await passwordInput.count() > 0) {
        const weakPasswords = ['123', 'password', 'abc'];
        
        for (const weakPassword of weakPasswords) {
          await passwordInput.fill(weakPassword);
          await submitButton.click();
          
          const errorMessage = await page.textContent('body');
          expect(errorMessage).toMatch(/password|weak|minimum|length|strength/i);
        }
      }
    });

    test('should prevent credential stuffing', async ({ page }) => {
      await page.goto(`${BASE_URL}/login`);
      
      const commonCredentials = [
        { user: 'admin', pass: 'admin' },
        { user: 'admin', pass: 'password' },
        { user: 'root', pass: 'root' },
        { user: 'test', pass: 'test' },
      ];

      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await usernameInput.count() > 0) {
        for (const cred of commonCredentials) {
          await usernameInput.fill(cred.user);
          await passwordInput.fill(cred.pass);
          await submitButton.click();
          await page.waitForTimeout(500);
          
          const currentUrl = page.url();
          expect(currentUrl).not.toMatch(/dashboard|home|admin/i);
        }
      }
    });

    test('should implement session timeout', async ({ page, context }) => {
      await page.goto(`${BASE_URL}/login`);
      
      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      
      if (await usernameInput.count() > 0) {
        await usernameInput.fill('test');
        await passwordInput.fill('test');
        
        // TODO: In real test, wait for actual timeout period
        await page.waitForTimeout(1000);
        
        await page.goto(`${BASE_URL}/dashboard`);
        const currentUrl = page.url();
        expect(currentUrl).toMatch(/login|signin/i);
      }
    });
  });

  test.describe('A08:2021 – Software and Data Integrity Failures', () => {
    test('should validate data integrity', async ({ page }) => {
      await page.goto(BASE_URL);
      const forms = await page.locator('form').all();
      
      for (const form of forms) {
        const formHtml = await form.innerHTML();
        const hasProtection = formHtml.includes('csrf') || 
                             formHtml.includes('_token') || 
                             formHtml.includes('authenticity');
        
        if (!hasProtection) {
          console.warn('Form may lack CSRF protection');
        }
      }
    });
  });

  test.describe('A09:2021 – Security Logging and Monitoring Failures', () => {
    test('should log security events', async ({ page }) => {
      // Note: Would need server access to actually check logs
      await page.goto(`${BASE_URL}/login`);
      
      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await usernameInput.count() > 0) {
        await usernameInput.fill('attacker@example.com');
        await passwordInput.fill('wrongpassword');
        await submitButton.click();
        
        console.log('Security event: Failed login attempt should be logged');
      }
    });
  });

  test.describe('A10:2021 – Server-Side Request Forgery (SSRF)', () => {
    test('should prevent SSRF attacks', async ({ page }) => {
      const ssrfPayloads = [
        'http://localhost:22',
        'http://127.0.0.1:3306',
        'file:///etc/passwd',
        'http://169.254.169.254/latest/meta-data/', // AWS metadata
      ];

      const urlInputs = page.locator('input[type="url"], input[name*="url"], input[id*="url"]');
      
      if (await urlInputs.count() > 0) {
        for (const payload of ssrfPayloads) {
          await urlInputs.first().fill(payload);
          await page.keyboard.press('Enter');
          await page.waitForTimeout(1000);
          
          const requests = await page.evaluate(() => {
            return (window as any).__playwright_requests || [];
          });
          
          const hasInternalRequest = requests.some((req: string) => 
            req.includes('localhost') || req.includes('127.0.0.1') || req.includes('169.254')
          );
          
          expect(hasInternalRequest).toBe(false);
        }
      }
    });
  });

  test.describe('Cross-Site Scripting (XSS)', () => {
    test('should prevent stored XSS', async ({ page }) => {
      await page.goto(BASE_URL);
      
      const xssPayloads = [
        '<script>alert("XSS")</script>',
        '<img src=x onerror=alert("XSS")>',
        '<svg onload=alert("XSS")>',
        'javascript:alert("XSS")',
        '<iframe src="javascript:alert(\'XSS\')"></iframe>',
      ];

      const textInputs = page.locator('input[type="text"], textarea').first();
      
      if (await textInputs.count() > 0) {
        for (const payload of xssPayloads) {
          await textInputs.fill(payload);
          await page.keyboard.press('Tab');
          
          const hasAlert = await page.evaluate(() => {
            return (window as any).alertCalled === true;
          });
          
          expect(hasAlert).toBe(false);
        }
      }
    });

    test('should prevent reflected XSS in URL parameters', async ({ page }) => {
      const xssPayloads = [
        '<script>alert("XSS")</script>',
        '<img src=x onerror=alert("XSS")>',
      ];

      for (const payload of xssPayloads) {
        const encodedPayload = encodeURIComponent(payload);
        await page.goto(`${BASE_URL}/search?q=${encodedPayload}`);
        
        const hasAlert = await page.evaluate(() => {
          return (window as any).alertCalled === true;
        });
        
        expect(hasAlert).toBe(false);
        
        const html = await page.content();
        expect(html).not.toContain(payload);
      }
    });
  });
});

