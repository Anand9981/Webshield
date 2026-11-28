/**
 * WebShield — Hash-based Client-Side Router with Query Parameter Parsing
 */

class Router {
  constructor(routes = {}) {
    this.routes = routes;
    this.currentRoute = '#/overview';
    this.currentParams = {};
    this.onRouteHandler = null;

    window.addEventListener('hashchange', () => this.handleHashChange());
  }

  setRoutes(routes) {
    this.routes = routes;
  }

  onRoute(handler) {
    this.onRouteHandler = handler;
  }

  navigate(hashPath) {
    window.location.hash = hashPath;
  }

  parseHash() {
    const raw = window.location.hash || '#/overview';
    const [pathPart, queryPart] = raw.split('?');
    const path = pathPart.startsWith('#/') ? pathPart : '#/overview';

    const params = {};
    if (queryPart) {
      const searchParams = new URLSearchParams(queryPart);
      for (const [key, value] of searchParams.entries()) {
        params[key] = value;
      }
    }

    return { path, params };
  }

  handleHashChange() {
    const { path, params } = this.parseHash();
    this.currentRoute = path;
    this.currentParams = params;

    const routeObj = this.routes[path] || this.routes['#/overview'];
    if (this.onRouteHandler && routeObj) {
      this.onRouteHandler(path, routeObj, params);
    }
  }

  start() {
    if (!window.location.hash) {
      this.navigate('#/overview');
    } else {
      this.handleHashChange();
    }
  }
}

export const router = new Router();
