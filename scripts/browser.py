"""Chromium acceptance checks against a running console."""

import os

from playwright.sync_api import sync_playwright

with sync_playwright() as pw:
    browser = pw.chromium.launch(
        # Headless Chromium normally hides the scrollbar that resizes the layout.
        ignore_default_args=["--hide-scrollbars"],
        args=[
            "--disable-dev-shm-usage",
            "--single-process",
            "--no-zygote",
            "--disable-gpu",
            "--disable-software-rasterizer",
            "--js-flags=--max-old-space-size=64",
        ],
    )
    page = browser.new_page(
        viewport={"width": 1280, "height": 900},
        permissions=["clipboard-read", "clipboard-write"],
        timezone_id="Asia/Kolkata",
    )
    page.set_default_timeout(45000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "response",
        lambda r: errors.append(f"{r.status} {r.url}") if r.status >= 400 else None,
    )

    def fit(width):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(150)
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), (
            width,
            page.url,
        )

    def click(selector):
        page.locator(selector).first.click()
        page.wait_for_function("()=>!request")

    def shell_bounds():
        return page.locator(
            ".brand img, nav a, .tools, .host > div, .period, #pause"
        ).evaluate_all(
            """nodes => nodes.map(node => {
              const {x, y, width, height} = node.getBoundingClientRect()
              return [x, y, width, height]
            })"""
        )

    page.add_init_script("""
        window.coldShift = 0
        new PerformanceObserver(list => {
          for (const shift of list.getEntries()) {
            if (!shift.hadRecentInput) window.coldShift += shift.value
          }
        }).observe({type: 'layout-shift', buffered: true})
    """)
    page.goto(os.getenv("SSHWATCH_URL", "http://127.0.0.1:8743"))
    page.wait_for_selector("#numbers .stat")
    page.wait_for_selector("#world path[data-country]")
    page.evaluate("document.fonts.ready")
    page.wait_for_function("()=>!document.getAnimations().length")
    assert page.evaluate("window.coldShift") < 0.01

    fit(1600)
    click("#pause")
    bounds = shell_bounds()
    for tab in ["incidents", "events", "bans", "pipeline", "overview"]:
        click(f'nav [data-view="{tab}"]')
        assert page.locator("#" + tab).is_visible()
        assert shell_bounds() == bounds, tab
    click("#allcountries")
    assert shell_bounds() == bounds
    click("#close")
    click("#pause")
    for w in [1440, 1024, 881, 840, 768, 741, 421, 390, 320]:
        fit(w)
    click("#zone")
    click('[data-zone="local"]')
    assert page.inner_text("#stamp").endswith("+05:30")
    click("#zone")
    page.fill("#zoneSearch", "Kathmandu")
    click("#matches button")
    assert page.inner_text("#stamp").endswith("+05:45")
    click("#theme")
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    page.reload()
    page.wait_for_selector("#numbers .stat")
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    assert page.inner_text("#stamp").endswith("+05:45")
    click("#range")
    assert page.input_value("input[name=start]") == page.evaluate(
        "wall(data.start).slice(0, 16)"
    )
    click("#cancel")
    click("#zone")
    click('[data-zone="UTC"]')
    click("#pause")
    assert page.inner_text("#stamp") == "Paused"
    click("#pause")
    click('[data-period="7d"]')
    assert page.locator("#legend button").count() == 3
    page.locator("#timeline").press("ArrowRight")
    assert page.locator("#tip").is_visible()
    page.locator("#timeline").press("Escape")
    click("#legend button")
    assert page.locator("#legend button").first.get_attribute("aria-pressed") == "false"
    click("#allcountries")
    assert page.locator("#drawer .rank").count() > 0
    click("#close")
    click("#sources .score")
    assert "IP risk" in page.inner_text("#detailtitle")
    click("#close")
    click('nav [data-view="incidents"]')
    assert page.locator("#incidenttable tr").count() > 1
    fit(320)
    page.screenshot(path="mobile-incidents.png")
    click("#incidenttable .score")
    assert page.locator("#detail .fact").count() == 5
    page.wait_for_selector("#milestones .first")
    click("#incidentTrail summary")
    assert page.locator("#records li").count() > 0
    if page.locator("#pageStatus button").count():
        click("#pageStatus button")
        page.locator("#records li").nth(50).wait_for(state="attached")
    click("#copyIncident")
    link = page.evaluate("navigator.clipboard.readText()")
    assert "incident=" in link and "start=" in link and "end=" in link
    initial = page.locator("#milestones time").first.get_attribute("datetime")
    page.goto(link)
    page.wait_for_selector("#drawer[open] #milestones .first")
    assert page.locator("#milestones time").first.get_attribute("datetime") == initial
    click("[data-session]")
    assert "incident=" not in page.url
    page.wait_for_selector("#eventtable tbody tr")
    fit(320)
    page.screenshot(path="mobile-events.png")
    assert page.locator("input[name=username]").is_hidden()
    click("#morefilters")
    assert page.locator("input[name=username]").is_visible()
    click("#morefilters")
    click('[data-clear="all"]')
    click('[data-period="7d"]')
    fit(1280)
    page.screenshot(path="event-log.png")
    click("#next")
    assert "2 /" in page.inner_text("#page")
    click("#prev")
    page.fill("input[name=username]", "admin")
    click("#search .primary")
    assert all(x == "admin" for x in page.locator("td [data-user]").all_inner_texts())
    click("#share")
    assert "username=admin" in page.evaluate("navigator.clipboard.readText()")
    for fmt in ["csv", "json"]:
        with page.expect_download() as result:
            page.locator("#" + fmt).click()
        assert result.value.suggested_filename.endswith("." + fmt)
        assert result.value.failure() is None
    click('[data-clear="username"]')
    click('nav [data-view="bans"]')
    fit(375)
    assert page.locator("#enforcement .stat").count() == 4
    click("#openonly")
    assert "Released" not in page.inner_text("#bantable")
    click('nav [data-view="pipeline"]')
    assert page.locator("#heartbeats i").count() == 60
    assert page.locator("#hours button").count() == 24
    click("#hours button")
    assert page.evaluate("view === 'events' && data.end - data.start === 3599")
    click('nav [data-view="overview"]')
    click('[data-period="90d"]')
    click("#range")
    page.fill(
        "input[name=start]",
        page.evaluate("new Date(Date.now()-86400000).toISOString().slice(0,16)"),
    )
    click("#custom .primary")
    assert "start=" in page.url
    click('[data-period="24h"]')
    click("#sources .ip")
    assert page.locator("#focus").is_visible()
    click('#focus [data-clear="ip"]')
    before = page.inner_text("#stamp")
    page.wait_for_function(
        "s=>document.querySelector('#stamp').textContent!==s", arg=before, timeout=25000
    )
    fit(1280)
    brand = page.locator(".brand").bounding_box()
    page.locator('.tools a[href="/observability"]').click()
    page.wait_for_url("**/observability")
    page.evaluate("document.fonts.ready")
    assert page.locator(".brand").bounding_box() == brand
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    page.locator("#theme").click()
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    with page.expect_download() as result:
        page.locator(".byline a[download]").click()
    assert result.value.suggested_filename == "SSHWatch-Case-Study.pdf"
    assert result.value.failure() is None
    for summary in page.locator(".study summary").all():
        summary.click()
    for width in (1440, 1081, 1024, 851, 850, 768, 421, 390, 355, 320):
        fit(width)
    for link in page.locator(".capture a").all():
        link.click()
        page.wait_for_selector("#viewer[open] img")
        page.locator("#viewer img").evaluate("image => image.decode()")
        assert page.get_attribute("#original", "href").endswith(link.get_attribute("href"))
        page.locator("#dismiss").click()
        assert not page.locator("#viewer").is_visible()
    page.locator('nav a[href="/?view=pipeline"]').click()
    page.wait_for_selector("#heartbeats i")
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    assert not errors, errors
    print(
        "SSHWatch 3.1 passed cold load, stable header, themes, time zones, navigation, "
        "incident links, filters, downloads, jail history, pipeline, automatic updates and case study"
    )
    browser.close()
