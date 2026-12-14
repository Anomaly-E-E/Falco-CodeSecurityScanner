function showComment(comment) {
  const box = document.getElementById('comments');
  const params = new URLSearchParams(window.location.search);
  const author = params.get('author');
  box.innerHTML = '<p><b>' + author + '</b>: ' + comment + '</p>';
}
