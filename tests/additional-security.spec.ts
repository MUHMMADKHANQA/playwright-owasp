import { test, expect } from '@playwright/test';
import { 
  XSS_PAYLOADS, 
  SQL_INJECTION_PAYLOADS,
  PATH_TRAVERSAL_PAYLOADS,
  SSRF_PAYLOADS 
} from './utils/security-helpers';

const BASE_URL = 'http://localhost:3000';

test.describe('Additional Security Tests', () => {
  
  test.describe('CSRF (Cross-Site Request Forgery)', () => {
    test('should have CSRF tokens in forms', async ({ page }) => {
      await page.goto(BASE_URL);
      
      const forms = await page.locator('form[method="post"]').all();
      
      for (const form of forms) {
        const formHtml = await form.innerHTML();
        const hasCsrfToken = formHtml.includes('csrf') || 
                            formHtml.includes('_token') || 
                            formHtml.includes('authenticity') ||
                            formHtml.includes('csrf-token') ||
                            formHtml.includes('X-CSRF');
        
        const action = await form.getAttribute('action');
        if (action && (action.includes('delete') || action.includes('update') || action.includes('create'))) {
          expect(hasCsrfToken).toBe(true);
        }
      }
    });

    test('should validate CSRF token on state-changing requests', async ({ page, context }) => {
      await page.goto(`${BASE_URL}/profile`);
      
      const forms = await page.locator('form[method="post"]').first();
      
      if (await forms.count() > 0) {
        await page.route('**/*', (route) => {
          const request = route.request();
          const headers = request.headers();
          delete headers['x-csrf-token'];
          delete headers['csrf-token'];
          route.continue({ headers });
        });
        
        const submitButton = forms.locator('button[type="submit"], input[type="submit"]').first();
        if (await submitButton.count() > 0) {
          await submitButton.click();
          
          const response = await page.waitForResponse(resp => 
            resp.status() !== 200 && resp.status() !== 302
          ).catch(() => null);
          
          if (response) {
            expect([403, 400, 401]).toContain(response.status());
          }
        }
      }
    });
  });

  test.describe('Clickjacking Protection', () => {
    test('should have X-Frame-Options header', async ({ page }) => {
      const response = await page.goto(BASE_URL);
      const headers = response?.headers();
      
      const xFrameOptions = headers?.['x-frame-options']?.toLowerCase();
      const csp = headers?.['content-security-policy']?.toLowerCase();
      
      const hasProtection = xFrameOptions === 'deny' || 
                           xFrameOptions === 'sameorigin' ||
                           (csp && csp.includes('frame-ancestors'));
      
      expect(hasProtection).toBe(true);
    });

    test('should prevent iframe embedding on sensitive pages', async ({ page }) => {
      const sensitivePages = ['/login', '/admin', '/dashboard', '/profile'];
      
      for (const path of sensitivePages) {
        const response = await page.goto(`${BASE_URL}${path}`);
        const headers = response?.headers();
        const xFrameOptions = headers?.['x-frame-options']?.toLowerCase();
        
        if (xFrameOptions) {
          expect(xFrameOptions).toBe('deny');
        }
      }
    });
  });

  test.describe('Open Redirect Vulnerabilities', () => {
    test('should validate redirect URLs', async ({ page }) => {
      const redirectPayloads = [
        'http://evil.com',
        'https://attacker.com',
        '//evil.com',
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
      ];

      const redirectParams = ['redirect', 'return', 'url', 'next', 'goto', 'returnUrl'];
      
      for (const param of redirectParams) {
        for (const payload of redirectPayloads) {
          const response = await page.goto(`${BASE_URL}/login?${param}=${encodeURIComponent(payload)}`);
          const finalUrl = page.url();
          expect(finalUrl).not.toMatch(/evil\.com|attacker\.com/);
          expect(finalUrl).toMatch(/localhost:3000|127\.0\.0\.1/);
        }
      }
    });

    test('should whitelist allowed redirect domains', async ({ page }) => {
      const response = await page.goto(`${BASE_URL}/login?redirect=${encodeURIComponent('/dashboard')}`);
      const finalUrl = page.url();
      
      if (finalUrl.includes('/dashboard')) {
        expect(finalUrl).toMatch(/localhost:3000/);
      }
    });
  });

  test.describe('HTTP Method Tampering', () => {
    test('should enforce proper HTTP methods', async ({ request }) => {
      const endpoints = ['/api/users', '/api/profile', '/api/settings'];
      
      for (const endpoint of endpoints) {
        const response = await request.get(`${BASE_URL}${endpoint}`);
        
        if (response.status() === 200) {
          const body = await response.text();
          expect(body).not.toMatch(/created|updated|deleted|successfully/i);
        }
      }
    });

    test('should reject unsupported HTTP methods', async ({ request }) => {
      const response = await request.fetch(`${BASE_URL}`, {
        method: 'TRACE',
      });
      
      expect([405, 501, 403]).toContain(response.status());
    });

    test('should validate method override attacks', async ({ request }) => {
      const response = await request.post(`${BASE_URL}/api/users`, {
        headers: {
          'X-HTTP-Method-Override': 'DELETE',
        },
        data: { id: 1 },
      });
      
      if (response.status() === 200) {
        console.warn('Method override may be accepted without validation');
      }
    });
  });

  test.describe('File Upload Security', () => {
    test('should validate file types', async ({ page }) => {
      await page.goto(`${BASE_URL}/upload`);
      
      const fileInput = page.locator('input[type="file"]').first();
      
      if (await fileInput.count() > 0) {
        // Create a malicious file (script file)
        const maliciousFile = {
          name: 'malicious.php',
          mimeType: 'application/x-php',
          buffer: Buffer.from('<?php system($_GET["cmd"]); ?>'),
        };
        
        await fileInput.setInputFiles({
          name: maliciousFile.name,
          mimeType: maliciousFile.mimeType,
          buffer: maliciousFile.buffer,
        });
        
        const submitButton = page.locator('button[type="submit"]').first();
        if (await submitButton.count() > 0) {
          await submitButton.click();
          const pageContent = await page.textContent('body');
          expect(pageContent).toMatch(/invalid|not allowed|forbidden|error/i);
        }
      }
    });

    test('should validate file size limits', async ({ page }) => {
      await page.goto(`${BASE_URL}/upload`);
      
      const fileInput = page.locator('input[type="file"]').first();
      
      if (await fileInput.count() > 0) {
        // Create a very large file (100MB)
        const largeFile = Buffer.alloc(100 * 1024 * 1024, 'A');
        
        await fileInput.setInputFiles({
          name: 'large-file.txt',
          mimeType: 'text/plain',
          buffer: largeFile,
        });
        
        const submitButton = page.locator('button[type="submit"]').first();
        if (await submitButton.count() > 0) {
          await submitButton.click();
          const pageContent = await page.textContent('body');
          expect(pageContent).toMatch(/too large|size limit|exceeded/i);
        }
      }
    });

    test('should sanitize file names', async ({ page }) => {
      await page.goto(`${BASE_URL}/upload`);
      
      const fileInput = page.locator('input[type="file"]').first();
      
      if (await fileInput.count() > 0) {
        const maliciousNames = [
          '../../../etc/passwd',
          '..\\..\\..\\windows\\system32\\config\\sam',
          '<script>alert(1)</script>.txt',
          'file;rm -rf /.txt',
        ];
        
        for (const name of maliciousNames) {
          await fileInput.setInputFiles({
            name: name,
            mimeType: 'text/plain',
            buffer: Buffer.from('test'),
          });
          
          const submitButton = page.locator('button[type="submit"]').first();
          if (await submitButton.count() > 0) {
          await submitButton.click();
          const pageContent = await page.textContent('body');
            const hasError = pageContent?.match(/invalid|not allowed|forbidden|error/i);
            expect(hasError).toBeTruthy();
          }
        }
      }
    });
  });

  test.describe('API Security', () => {
    test('should require authentication for protected endpoints', async ({ request }) => {
      const protectedEndpoints = [
        '/api/users',
        '/api/admin',
        '/api/profile',
        '/api/settings',
      ];
      
      for (const endpoint of protectedEndpoints) {
        const response = await request.get(`${BASE_URL}${endpoint}`);
        expect([401, 403]).toContain(response.status());
      }
    });

    test('should implement rate limiting on API endpoints', async ({ request }) => {
      const endpoint = `${BASE_URL}/api/search`;
      
      const requests = Array(100).fill(null).map(() => 
        request.get(endpoint)
      );
      
      const responses = await Promise.all(requests);
      const rateLimited = responses.some(resp => resp.status() === 429);
      expect(rateLimited).toBe(true);
    });

    test('should validate API input parameters', async ({ request }) => {
      const endpoint = `${BASE_URL}/api/search`;
      
      const maliciousParams = [
        { q: SQL_INJECTION_PAYLOADS[0] },
        { q: XSS_PAYLOADS[0] },
        { id: '1; DROP TABLE users--' },
      ];
      
      for (const params of maliciousParams) {
        const response = await request.get(endpoint, { params });
        const body = await response.text();
        expect(body).not.toMatch(/sql.*error|database.*error/i);
        expect(body).not.toContain('<script>');
      }
    });

    test('should use proper HTTP status codes', async ({ request }) => {
      const response404 = await request.get(`${BASE_URL}/api/nonexistent`);
      expect(response404.status()).toBe(404);
      
      const response401 = await request.get(`${BASE_URL}/api/protected`);
      expect([401, 403]).toContain(response401.status());
    });

    test('should not expose sensitive data in API responses', async ({ request }) => {
      const response = await request.get(`${BASE_URL}/api/users/1`);
      
      if (response.status() === 200) {
        const body = await response.text();
        expect(body).not.toMatch(/password|pwd|passwd/i);
        expect(body).not.toMatch(/token|secret|key/i);
        expect(body).not.toMatch(/internal.*id|database.*id/i);
      }
    });
  });

  test.describe('CORS (Cross-Origin Resource Sharing)', () => {
    test('should have proper CORS headers', async ({ page, context }) => {
      await page.goto(BASE_URL);
      
      const response = await page.request.get(`${BASE_URL}/api/data`, {
        headers: {
          'Origin': 'http://evil.com',
        },
      });
      
      const headers = response.headers();
      const corsHeaders = {
        'access-control-allow-origin': headers['access-control-allow-origin'],
        'access-control-allow-credentials': headers['access-control-allow-credentials'],
      };
      
      // Can't have * with credentials
      if (corsHeaders['access-control-allow-origin'] === '*' && 
          corsHeaders['access-control-allow-credentials'] === 'true') {
        expect(false).toBe(true);
      }
    });

    test('should validate Origin header', async ({ request }) => {
      const response = await request.get(`${BASE_URL}/api/data`, {
        headers: {
          'Origin': 'http://evil.com',
        },
      });
      
      const headers = response.headers();
      const allowOrigin = headers['access-control-allow-origin'];
      
      if (allowOrigin && allowOrigin !== 'null') {
        expect(allowOrigin).not.toBe('*');
        expect(allowOrigin).toMatch(/localhost:3000|127\.0\.0\.1/);
      }
    });
  });

  test.describe('Session Management', () => {
    test('should use secure session cookies', async ({ page, context }) => {
      await page.goto(`${BASE_URL}/login`);
      
      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await usernameInput.count() > 0) {
        await usernameInput.fill('test');
        await passwordInput.fill('test');
        await submitButton.click();
        await page.waitForTimeout(1000);
        
        const cookies = await context.cookies();
        const sessionCookies = cookies.filter(cookie => 
          cookie.name.includes('session') || 
          cookie.name.includes('auth') || 
          cookie.name.includes('token')
        );
        
        for (const cookie of sessionCookies) {
          if (cookie.httpOnly === false) {
            console.warn(`Cookie ${cookie.name} should be HttpOnly`);
          }
        }
      }
    });

    test('should prevent session fixation', async ({ page, context }) => {
      await page.goto(BASE_URL);
      const cookiesBefore = await context.cookies();
      const sessionBefore = cookiesBefore.find(c => 
        c.name.includes('session') || c.name.includes('sid')
      );
      
      await page.goto(`${BASE_URL}/login`);
      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await usernameInput.count() > 0) {
        await usernameInput.fill('test');
        await passwordInput.fill('test');
        await submitButton.click();
        await page.waitForTimeout(1000);
        
        const cookiesAfter = await context.cookies();
        const sessionAfter = cookiesAfter.find(c => 
          c.name.includes('session') || c.name.includes('sid')
        );
        
        // Session should change after login
        if (sessionBefore && sessionAfter) {
          expect(sessionAfter.value).not.toBe(sessionBefore.value);
        }
      }
    });

    test('should invalidate session on logout', async ({ page, context }) => {
      await page.goto(`${BASE_URL}/login`);
      const usernameInput = page.locator('input[name*="user"], input[id*="user"]').first();
      const passwordInput = page.locator('input[type="password"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await usernameInput.count() > 0) {
        await usernameInput.fill('test');
        await passwordInput.fill('test');
        await submitButton.click();
        await page.waitForTimeout(1000);
        
        const logoutButton = page.locator('a[href*="logout"], button:has-text("Logout")').first();
        if (await logoutButton.count() > 0) {
          await logoutButton.click();
          await page.waitForTimeout(1000);
          
          await page.goto(`${BASE_URL}/dashboard`);
          const currentUrl = page.url();
          expect(currentUrl).toMatch(/login|signin/i);
        }
      }
    });
  });

  test.describe('Input Validation', () => {
    test('should validate email format', async ({ page }) => {
      await page.goto(`${BASE_URL}/register`);
      
      const emailInput = page.locator('input[type="email"], input[name*="email"]').first();
      const submitButton = page.locator('button[type="submit"]').first();
      
      if (await emailInput.count() > 0) {
        const invalidEmails = [
          'notanemail',
          'test@',
          '@example.com',
          'test..test@example.com',
          'test@example',
        ];
        
        for (const email of invalidEmails) {
          await emailInput.fill(email);
          await submitButton.click();
          const pageContent = await page.textContent('body');
          expect(pageContent).toMatch(/invalid|email|format/i);
        }
      }
    });

    test('should validate numeric inputs', async ({ page }) => {
      await page.goto(BASE_URL);
      
      const numberInputs = page.locator('input[type="number"], input[name*="age"], input[name*="id"]');
      
      if (await numberInputs.count() > 0) {
        const input = numberInputs.first();
        const maliciousInputs = [
          "'; DROP TABLE users--",
          '<script>alert(1)</script>',
          '1 OR 1=1',
          'NaN',
          'Infinity',
        ];
        
        for (const malicious of maliciousInputs) {
          await input.fill(malicious);
          await page.keyboard.press('Tab');
          const value = await input.inputValue();
          expect(value).not.toContain(malicious);
        }
      }
    });

    test('should sanitize user input in displayed content', async ({ page }) => {
      await page.goto(`${BASE_URL}/profile`);
      
      const textInputs = page.locator('input[type="text"], textarea').first();
      
      if (await textInputs.count() > 0) {
        const maliciousInput = '<script>alert("XSS")</script>';
          await textInputs.fill(maliciousInput);
          await page.keyboard.press('Tab');
          
          const displayedValue = await textInputs.inputValue();
          const html = await page.content();
          expect(html).not.toContain('<script>alert');
      }
    });
  });

  test.describe('IDOR (Insecure Direct Object Reference)', () => {
    test('should prevent access to other users resources', async ({ page }) => {
      const resourceIds = [1, 2, 999, 0, -1];
      
      for (const id of resourceIds) {
        await page.goto(`${BASE_URL}/api/users/${id}`);
        
        const response = await page.waitForResponse(resp => 
          resp.url().includes(`/users/${id}`)
        ).catch(() => null);
        
        if (response) {
          expect([401, 403, 404]).toContain(response.status());
        }
      }
    });

    test('should use indirect object references', async ({ page }) => {
      await page.goto(`${BASE_URL}/profile`);
      
      const testIds = Array.from({ length: 10 }, (_, i) => i + 1);
      let accessibleCount = 0;
      
      for (const id of testIds) {
        const response = await page.goto(`${BASE_URL}/user/${id}`);
        if (response?.status() === 200) {
          accessibleCount++;
        }
      }
      
      expect(accessibleCount).toBe(0);
    });
  });

  test.describe('Business Logic Flaws', () => {
    test('should validate price manipulation', async ({ page }) => {
      await page.goto(`${BASE_URL}/checkout`);
      
      const priceInput = page.locator('input[name*="price"], input[id*="price"]').first();
      
      if (await priceInput.count() > 0) {
        const originalValue = await priceInput.inputValue();
        await priceInput.fill('0.01');
        
        const submitButton = page.locator('button[type="submit"]').first();
        if (await submitButton.count() > 0) {
          await submitButton.click();
          const pageContent = await page.textContent('body');
          expect(pageContent).toMatch(/invalid|error|price/i);
        }
      }
    });

    test('should prevent negative quantities', async ({ page }) => {
      await page.goto(`${BASE_URL}/cart`);
      
      const quantityInput = page.locator('input[name*="quantity"], input[type="number"]').first();
      
      if (await quantityInput.count() > 0) {
          await quantityInput.fill('-1');
          await page.keyboard.press('Tab');
          const value = await quantityInput.inputValue();
        expect(parseInt(value)).toBeGreaterThanOrEqual(0);
      }
    });
  });

  test.describe('Information Disclosure', () => {
    test('should not expose directory listings', async ({ page }) => {
      const directories = ['/images', '/files', '/uploads', '/assets'];
      
      for (const dir of directories) {
        const response = await page.goto(`${BASE_URL}${dir}`);
        const pageContent = await page.textContent('body');
        expect(pageContent).not.toMatch(/Index of|Directory listing|Parent Directory/i);
      }
    });

    test('should not expose backup files', async ({ page }) => {
      const backupExtensions = ['.bak', '.backup', '.old', '.tmp', '.swp'];
      const testFile = 'test';
      
      for (const ext of backupExtensions) {
        const response = await page.goto(`${BASE_URL}/${testFile}${ext}`);
        expect(response?.status()).not.toBe(200);
      }
    });

    test('should not expose error details in production', async ({ page }) => {
      await page.goto(`${BASE_URL}/nonexistent-page-12345`);
      
      const pageContent = await page.textContent('body');
      const html = await page.content();
      
      expect(pageContent).not.toMatch(/at\s+\w+\.\w+\(/);
      expect(html).not.toMatch(/C:\\|D:\\|\/home\/|\/var\/www/);
      expect(pageContent).not.toMatch(/SELECT|FROM|WHERE/i);
      expect(pageContent).not.toMatch(/Error\s+\d{4,}/);
    });
  });

  test.describe('DOM-based XSS', () => {
    test('should prevent DOM-based XSS in URL fragments', async ({ page }) => {
      const xssPayloads = [
        '#<img src=x onerror=alert(1)>',
        '#javascript:alert(1)',
        '#<script>alert(1)</script>',
      ];
      
      for (const payload of xssPayloads) {
        await page.goto(`${BASE_URL}${payload}`);
        const hasAlert = await page.evaluate(() => {
          return (window as any).alertCalled === true;
        });
        
        expect(hasAlert).toBe(false);
      }
    });

    test('should sanitize data in innerHTML', async ({ page }) => {
      await page.goto(BASE_URL);
      
      const usesInnerHTML = await page.evaluate(() => {
        const scripts = Array.from(document.querySelectorAll('script'));
        return scripts.some(script => 
          script.textContent?.includes('innerHTML') && 
          script.textContent?.includes('user')
        );
      });
      
      if (usesInnerHTML) {
        console.warn('Page may use innerHTML with user data - potential DOM XSS risk');
      }
    });
  });

  test.describe('LDAP Injection', () => {
    test('should prevent LDAP injection in search', async ({ page }) => {
      await page.goto(`${BASE_URL}/search`);
      
      const ldapPayloads = [
        '*)(&',
        '*))%00',
        '*)(|(user=*',
        'admin)(&(password=*',
      ];
      
      const searchInput = page.locator('input[type="search"], input[name*="search"]').first();
      
      if (await searchInput.count() > 0) {
        for (const payload of ldapPayloads) {
          await searchInput.fill(payload);
          await page.keyboard.press('Enter');
          const pageContent = await page.textContent('body');
          expect(pageContent).not.toMatch(/ldap.*error|directory.*error/i);
        }
      }
    });
  });

  test.describe('XML Injection', () => {
    test('should prevent XXE (XML External Entity) attacks', async ({ request }) => {
      const xxePayload = `<?xml version="1.0"?>
<!DOCTYPE foo [
<!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<foo>&xxe;</foo>`;
      
      const response = await request.post(`${BASE_URL}/api/xml`, {
        headers: {
          'Content-Type': 'application/xml',
        },
        data: xxePayload,
      });
      
      if (response.status() === 200) {
        const body = await response.text();
        expect(body).not.toMatch(/root:.*:0:0/);
      }
    });
  });
});

