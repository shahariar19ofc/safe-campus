// SafeCampus frontend helpers
document.querySelectorAll('input[type="file"]').forEach(input => {
  input.addEventListener('change', () => {
    const file = input.files && input.files[0];
    if (file && file.size > 8 * 1024 * 1024) {
      alert('Please select a file smaller than 8 MB.');
      input.value = '';
    }
  });
});
