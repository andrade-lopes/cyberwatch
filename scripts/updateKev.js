import { mkdir, writeFile } from 'node:fs/promises';

const CISA_KEV_URL =
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

const OUTPUT_DIR = 'public/data';
const OUTPUT_FILE = `${OUTPUT_DIR}/known-exploited-vulnerabilities.json`;

async function updateKevCatalog() {
    console.log('Downloading the official CISA KEV catalog...');

    const response = await fetch(CISA_KEV_URL);

    if (!response.ok) {
        throw new Error(`CISA request failed: HTTP ${response.status}`);
    }

    const data = await response.json();

    if (!Array.isArray(data.vulnerabilities)) {
        throw new Error('Invalid CISA KEV catalog format.');
    }

    await mkdir(OUTPUT_DIR, { recursive: true });

    await writeFile(
        OUTPUT_FILE,
        JSON.stringify(data, null, 2),
        'utf8'
    );

    console.log(`Catalog version: ${data.catalogVersion}`);
    console.log(`Vulnerabilities: ${data.vulnerabilities.length}`);
    console.log(`Saved to: ${OUTPUT_FILE}`);
}

updateKevCatalog().catch((error) => {
    console.error('Failed to update CISA KEV catalog:', error.message);
    process.exitCode = 1;
});
