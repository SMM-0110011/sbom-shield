// Small helper so any layer can raise an error with an HTTP status code
function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

module.exports = httpError;
