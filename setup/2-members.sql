-- Run after both users exist under Authentication > Users.
-- Replace the two emails and names, then run. Don't save the real emails in this file.
insert into public.members (user_id, name)
select u.id, v.name
from (values
  ('first@example.com',  'Your name'),
  ('second@example.com', 'Partner name')
) as v(email, name)
join auth.users u on lower(u.email) = lower(v.email);

-- This should list two rows. If not, an email above doesn't match.
select name from public.members;
