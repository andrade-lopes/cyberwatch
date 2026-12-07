
import './css/variables.css'
import './style.css'
import { searchCves } from './js/nvdApi.js'
import { normalizeNvdVulnerability } from './js/vulnerabilityNormalizer.js'

document.querySelector('#app').innerHTML = `
  <div class="dashboard">

    <aside class="sidebar">
      <div class="brand">
        <h2>CyberWatch</h2>
        <p>Security Dashboard</p>
      </div>

      <nav class="navigation">
        <a href="#" class="nav-link active">Dashboard</a>
        <a href="#search-form" class="nav-link">Vulnerability Search</a>
        <a href="#" class="nav-link">Favorites</a>
      </nav>

      <div class="sidebar-footer">
        <p>CyberWatch v1.0</p>
      </div>
    </aside>

    <main class="main-content">

      <header class="page-header">
        <div>
          <h1>Security Dashboard</h1>
          <p>Monitor and explore security vulnerabilities.</p>
        </div>
      </header>

      <section class="welcome-section">
        <h2>Welcome to CyberWatch</h2>
        <p>
          Stay informed about the latest cybersecurity
          vulnerabilities and security threats.
        </p>
      </section>

      <section class="statistics">
        <article class="card">
          <h3>Total Vulnerabilities</h3>
          <p class="stat-value" id="total-count">--</p>
        </article>

        <article class="card">
          <h3>Critical</h3>
          <p class="stat-value critical" id="critical-count">--</p>
        </article>

        <article class="card">
          <h3>High</h3>
          <p class="stat-value high" id="high-count">--</p>
        </article>

        <article class="card">
          <h3>Medium</h3>
          <p class="stat-value medium" id="medium-count">--</p>
        </article>
      </section>

      <section class="card search-section">
        <h2>Search Vulnerabilities</h2>
        <p>Search the National Vulnerability Database (NVD).</p>

        <form id="search-form">
          <input
            type="search"
            id="search-input"
            placeholder="Enter a keyword, e.g. Microsoft"
            aria-label="Search vulnerabilities"
            required
          >

          <button type="submit">Search</button>
        </form>
      </section>

      <section class="results-section">
        <h2>Search Results</h2>

        <div id="search-status" aria-live="polite">
          <p>Search for a keyword to explore vulnerabilities.</p>
        </div>

        <div id="vulnerability-results"></div>
      </section>

    </main>
  </div>
`

const searchForm = document.querySelector('#search-form')
const searchInput = document.querySelector('#search-input')
const searchStatus = document.querySelector('#search-status')
const resultsContainer = document.querySelector('#vulnerability-results')
const searchButton = searchForm.querySelector('button')

searchForm.addEventListener('submit', async (event) => {
  event.preventDefault()

  const keyword = searchInput.value.trim()

  if (!keyword) {
    searchStatus.textContent = 'Please enter a search keyword.'
    return
  }

  searchButton.disabled = true
  searchButton.textContent = 'Searching...'
  searchStatus.textContent = `Searching for "${keyword}"...`
  resultsContainer.replaceChildren()

  try {
    const data = await searchCves(keyword)

    const normalizedVulnerabilities =
      data.vulnerabilities.map(normalizeNvdVulnerability)

    updateStatistics(normalizedVulnerabilities, data.totalResults)
    displayVulnerabilities(normalizedVulnerabilities)

    if (data.vulnerabilities.length === 0) {
      searchStatus.textContent = 'No vulnerabilities found.'
    } else {
      searchStatus.textContent =
        `Found ${data.totalResults.toLocaleString()} vulnerabilities. ` +
        `Showing ${data.vulnerabilities.length} results.`
    }

  } catch (error) {
    searchStatus.textContent = error.message
    resetStatistics()
  } finally {
    searchButton.disabled = false
    searchButton.textContent = 'Search'
  }
})


function displayVulnerabilities(vulnerabilities) {
  resultsContainer.replaceChildren()

  vulnerabilities.forEach((item) => {
    const card = document.createElement('article')
    card.className = 'card vulnerability-card'

    const header = document.createElement('div')
    header.className = 'vulnerability-header'

    const identifier = document.createElement('strong')
    identifier.textContent = item.id

    const badge = document.createElement('span')
    badge.className = `severity-badge severity-${item.severity.toLowerCase()}`
    badge.textContent = item.severity

    header.append(identifier, badge)

    const descriptionElement = document.createElement('p')
    descriptionElement.textContent = item.description

    const metadata = document.createElement('p')
    metadata.className = 'vulnerability-metadata'

    const published = item.publishedDate
      ? new Date(item.publishedDate).toLocaleDateString()
      : 'Unknown'

    metadata.textContent =
      `CVSS Score: ${item.cvssScore ?? 'N/A'} | Published: ${published}`

    card.append(header, descriptionElement, metadata)
    resultsContainer.append(card)
  })
}


function updateStatistics(vulnerabilities, totalResults) {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0
  }

  vulnerabilities.forEach((item) => {
    const severity = item.severity.toUpperCase()

    if (Object.hasOwn(counts, severity)) {
      counts[severity]++
    }
  })

  document.querySelector('#total-count').textContent =
    totalResults.toLocaleString()

  document.querySelector('#critical-count').textContent = counts.CRITICAL
  document.querySelector('#high-count').textContent = counts.HIGH
  document.querySelector('#medium-count').textContent = counts.MEDIUM
}

function resetStatistics() {
  document.querySelector('#total-count').textContent = '--'
  document.querySelector('#critical-count').textContent = '--'
  document.querySelector('#high-count').textContent = '--'
  document.querySelector('#medium-count').textContent = '--'
}
