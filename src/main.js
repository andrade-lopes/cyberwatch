
import './css/variables.css'
import './style.css'
import { searchCves } from './js/nvdApi.js'
import { normalizeNvdVulnerability } from './js/vulnerabilityNormalizer.js'
import { loadDashboardData } from './js/dashboard.js'
import { fetchJson } from './js/apiService.js'

let kevIdsPromise

async function getKevIds() {
  if (!kevIdsPromise) {
    kevIdsPromise = fetchJson(
      `${import.meta.env.BASE_URL}data/known-exploited-vulnerabilities.json`
    ).then((data) =>
      new Set(
        (data.vulnerabilities ?? []).map((item) => item.cveID)
      )
    )
  }

  return kevIdsPromise
}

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
          <h3>NVD Vulnerabilities (30 Days)</h3>
          <p class="stat-value" id="total-count">--</p>
        </article>

        <article class="card">
          <h3>Critical (Latest 10)</h3>
          <p class="stat-value critical" id="critical-count">--</p>
        </article>

        <article class="card">
          <h3>High (Latest 10)</h3>
          <p class="stat-value high" id="high-count">--</p>
        </article>

        <article class="card">
          <h3>Medium (Latest 10)</h3>
          <p class="stat-value medium" id="medium-count">--</p>
        </article>

        <p class="statistics-note">
          Severity counts are based on the 10 most recent records retrieved.
        </p>
      </section>

      <section class="dashboard-sections">

        <section class="card recent-section">
          <h2>Recent Vulnerabilities</h2>
          <p>Latest vulnerabilities published in the NVD.</p>
          <div id="recent-vulnerabilities" aria-live="polite">
            <p>Loading recent vulnerabilities...</p>
          </div>
        </section>

        <section class="card kev-section">
          <h2>Known Exploited Vulnerabilities</h2>
          <p>
            Vulnerabilities confirmed as exploited by CISA.
          </p>
          <p class="kev-total">
            CISA KEV Total:
            <strong id="kev-count">--</strong>
          </p>
          <div id="kev-vulnerabilities" aria-live="polite">
            <p>Loading CISA catalog...</p>
          </div>
        </section>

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

        <div id="results-controls" class="results-controls" hidden>
          <label>
            Severity
            <select id="severity-filter">
              <option value="all">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Unknown">Unknown</option>
            </select>
          </label>

          <label>
            Sort by
            <select id="sort-order">
              <option value="date-desc">Newest First</option>
              <option value="date-asc">Oldest First</option>
              <option value="score-desc">Highest CVSS</option>
              <option value="score-asc">Lowest CVSS</option>
            </select>
          </label>
        </div>

        <div id="search-status" aria-live="polite">
          <p>Search for a keyword to explore vulnerabilities.</p>
        </div>

        <div id="vulnerability-results"></div>


        <div id="vulnerability-details" class="card vulnerability-details" hidden>
          <div class="vulnerability-details-header">
            <h2>Vulnerability Details</h2>
            <button type="button" id="close-details">Close</button>
          </div>

          <div id="vulnerability-details-content"></div>
        </div>

      </section>

    </main>
  </div>
`

const searchForm = document.querySelector('#search-form')
const searchInput = document.querySelector('#search-input')
const searchStatus = document.querySelector('#search-status')
const resultsContainer = document.querySelector('#vulnerability-results')
const searchButton = searchForm.querySelector('button')
const resultsControls = document.querySelector('#results-controls')
const severityFilter = document.querySelector('#severity-filter')
const sortOrder = document.querySelector('#sort-order')
const detailsPanel = document.querySelector('#vulnerability-details')
const detailsContent = document.querySelector('#vulnerability-details-content')
const closeDetailsButton = document.querySelector('#close-details')

let currentVulnerabilities = []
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
    const kevIds = await getKevIds()

    const normalizedVulnerabilities =
      data.vulnerabilities.map((item) => {
        const vulnerability = normalizeNvdVulnerability(item)

        vulnerability.isKev = kevIds.has(vulnerability.id)

        return vulnerability
      })

    currentVulnerabilities = normalizedVulnerabilities

    updateStatistics(normalizedVulnerabilities, data.totalResults)

    resultsControls.hidden = normalizedVulnerabilities.length === 0

    displayFilteredVulnerabilities()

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


function displayFilteredVulnerabilities() {
  const selectedSeverity = severityFilter.value
  const selectedSort = sortOrder.value

  let filtered = [...currentVulnerabilities]

  if (selectedSeverity !== 'all') {
    filtered = filtered.filter(
      (item) => item.severity.toLowerCase() === selectedSeverity.toLowerCase()
    )
  }

  filtered.sort((a, b) => {
    if (selectedSort === 'score-desc') {
      return (b.cvssScore ?? -1) - (a.cvssScore ?? -1)
    }

    if (selectedSort === 'score-asc') {
      return (a.cvssScore ?? Infinity) - (b.cvssScore ?? Infinity)
    }

    const dateA = new Date(a.publishedDate ?? 0).getTime()
    const dateB = new Date(b.publishedDate ?? 0).getTime()

    return selectedSort === 'date-asc'
      ? dateA - dateB
      : dateB - dateA
  })

  displayVulnerabilities(filtered)

  searchStatus.textContent =
    `Showing ${filtered.length} of ${currentVulnerabilities.length} results.`
}

severityFilter.addEventListener('change', displayFilteredVulnerabilities)
sortOrder.addEventListener('change', displayFilteredVulnerabilities)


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

    if (item.isKev) {
      const kevBadge = document.createElement('span')
      kevBadge.className = 'kev-badge'
      kevBadge.textContent = 'CISA KEV'
      header.append(kevBadge)
    }

    const descriptionElement = document.createElement('p')
    descriptionElement.textContent = item.description

    const metadata = document.createElement('p')
    metadata.className = 'vulnerability-metadata'

    const published = item.publishedDate
      ? new Date(item.publishedDate).toLocaleDateString()
      : 'Unknown'

    metadata.textContent =
      `CVSS Score: ${item.cvssScore ?? 'N/A'} | Published: ${published}`

    const detailsButton = document.createElement('button')
    detailsButton.type = 'button'
    detailsButton.textContent = 'View Details'

    detailsButton.addEventListener('click', () => {
      showVulnerabilityDetails(item)
    })

    card.append(header, descriptionElement, metadata, detailsButton)
    resultsContainer.append(card)
  })
}


function showVulnerabilityDetails(item) {
  detailsContent.replaceChildren()

  function addDetail(label, value) {
    const section = document.createElement('div')
    section.className = 'detail-group'

    const heading = document.createElement('h3')
    heading.textContent = label

    const content = document.createElement('p')
    content.textContent = value || 'Not available'

    section.append(heading, content)
    detailsContent.append(section)
  }

  addDetail('CVE ID', item.id)
  addDetail('Title', item.title)
  addDetail('Description', item.description)
  addDetail('Severity', item.severity)
  addDetail('CVSS Score', item.cvssScore?.toString())
  addDetail(
    'Published Date',
    item.publishedDate
      ? new Date(item.publishedDate).toLocaleDateString()
      : 'Not available'
  )
  addDetail(
    'Last Modified',
    item.lastModifiedDate
      ? new Date(item.lastModifiedDate).toLocaleDateString()
      : 'Not available'
  )
  addDetail(
    'Affected Products',
    item.affectedProducts?.join(', ')
  )
  addDetail(
    'Weaknesses',
    item.weaknesses?.join(', ')
  )

  const referencesSection = document.createElement('div')
  referencesSection.className = 'detail-group'

  const referencesHeading = document.createElement('h3')
  referencesHeading.textContent = 'References'
  referencesSection.append(referencesHeading)

  if (item.references?.length) {
    const list = document.createElement('ul')

    item.references.forEach((url) => {
      const listItem = document.createElement('li')
      const link = document.createElement('a')

      link.href = url
      link.textContent = url
      link.target = '_blank'
      link.rel = 'noopener noreferrer'

      listItem.append(link)
      list.append(listItem)
    })

    referencesSection.append(list)
  } else {
    addDetail('References', 'Not available')
  }

  if (item.references?.length) {
    detailsContent.append(referencesSection)
  }

  detailsPanel.hidden = false
  detailsPanel.scrollIntoView({ behavior: 'smooth', block: 'start' })
}

closeDetailsButton.addEventListener('click', () => {
  detailsPanel.hidden = true
  detailsContent.replaceChildren()
})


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


function displayDashboardData(data) {
  document.querySelector('#total-count').textContent =
    data.totalVulnerabilities.toLocaleString()

  document.querySelector('#critical-count').textContent =
    data.severityCounts.critical

  document.querySelector('#high-count').textContent =
    data.severityCounts.high

  document.querySelector('#medium-count').textContent =
    data.severityCounts.medium

  document.querySelector('#kev-count').textContent =
    data.kevTotal.toLocaleString()

  displayRecentVulnerabilities(data.recentVulnerabilities)
  displayKevVulnerabilities(data.knownExploited.slice(0, 5))
}

function displayRecentVulnerabilities(vulnerabilities) {
  const container = document.querySelector('#recent-vulnerabilities')
  container.replaceChildren()

  vulnerabilities.slice(0, 5).forEach((item) => {
    const article = document.createElement('article')
    article.className = 'dashboard-vulnerability'

    const title = document.createElement('strong')
    title.textContent = item.id

    const description = document.createElement('p')
    description.textContent = item.description

    const severity = document.createElement('span')
    severity.className =
      `severity-badge severity-${item.severity.toLowerCase()}`
    severity.textContent = item.severity

    article.append(title, severity, description)
    container.append(article)
  })
}

function displayKevVulnerabilities(vulnerabilities) {
  const container = document.querySelector('#kev-vulnerabilities')
  container.replaceChildren()

  vulnerabilities.forEach((item) => {
    const article = document.createElement('article')
    article.className = 'dashboard-vulnerability'

    const title = document.createElement('strong')
    title.textContent = item.id

    const description = document.createElement('p')
    description.textContent = item.title

    const date = document.createElement('p')
    date.textContent =
      `Added to KEV: ${item.kevDetails.dateAdded ?? 'Unknown'}`

    article.append(title, description, date)
    container.append(article)
  })
}


async function initializeDashboard() {
  const recentContainer = document.querySelector('#recent-vulnerabilities')
  const kevContainer = document.querySelector('#kev-vulnerabilities')

  try {
    const data = await loadDashboardData()
    displayDashboardData(data)
  } catch (error) {
    console.error('Dashboard loading error:', error)

    recentContainer.textContent =
      'Unable to load recent vulnerabilities. Please try again later.'

    kevContainer.textContent =
      'Unable to load the CISA KEV catalog. Please try again later.'
  }
}

initializeDashboard()
